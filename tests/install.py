"""Unpack a production Debian payload into a private, unprivileged dpkg root.
No host package changes. Optional device check uses an isolated copy of /usr.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import argparse
import json
import os
import subprocess as sp

import device


def check_package(work,with_device):
    version=next(s.split()[1] for s in Path('native/debian.control').read_text().splitlines()
                 if s.startswith('Version:'))
    package=Path('censorate_'+version+'_amd64.deb').resolve()
    base=work/'usr/lib/censorate'
    app=work/'usr/bin/censorate'
    dpkg=['dpkg','--root='+str(work),'--log='+str(work/'dpkg.log'),'--force-not-root']
    sp.run([*dpkg,'--unpack',package],check=True)
    assert app.is_symlink() and app.resolve()==base/'bin/censorate'
    contents={str(path.relative_to(base)) for path in base.rglob('*') if path.is_file()}
    with ZipFile('Censorate-Linux-x86_64.zip') as zipped:
        assert sorted(zipped.namelist())==sorted('censorate/'+name for name in contents)
        for name in contents:
            path=base/name
            assert path.read_bytes()==zipped.read('censorate/'+name)
            assert path.stat().st_mode&0o7777==(0o755 if name.startswith('bin/') else 0o644)
            assert not path.is_symlink()
    assert {p for p in (work/'usr').rglob('*') if not p.is_dir()}=={app,*(base/s for s in contents)}
    assert {p.name for p in (base/'bin').iterdir()}=={'analyze','censorate','censorate-capture','censorate-export'}
    assert all(file.suffix in {'.list','.md5sums'} for file in (work/'var/lib/dpkg/info').glob('censorate.*'))
    env={**os.environ,'PATH':'/no-programs'}
    def doctor(status):
        r=sp.run([app,'doctor'],capture_output=True,env=env,timeout=5)
        assert r.returncode==status and not r.stderr,r
        return json.loads(r.stdout)
    preflight=doctor(2)
    assert preflight['offlineChecksPassed'] and not preflight['captureChecksPassed']
    assert 'cap_net_raw=ep is absent' in ' '.join(preflight['captureIssues'])
    listed=json.loads(sp.check_output([app,'controllers','list'],env=env))
    assert len(listed)==3
    for entry in listed:
        name=entry['id']
        profile=base/f'profiles/{name}.v1.json'
        target=base/f'profiles/targets/{name}.json'
        report=json.loads(sp.check_output([app,'controllers','check',profile,target],env=env))
        assert report['status']=='compatible' and entry['sha256']==report['plan']['sha256']
    target.rename(work/'target')
    assert 'controller profile' in ' '.join(doctor(1)['offlineIssues'])
    (work/'target').rename(target)
    for name,code,state in [('rejected',2,'retry_required'),('restored',0,'restored')]:
        r=sp.run([app,'controllers','recovery',base/f'sample/recovery-{name}.json'],
                 capture_output=True,env=env,timeout=5)
        assert r.returncode==code and json.loads(r.stdout)['state']==state
    assert not (base/'bin/recovery-worker').exists()
    bad=base/'viewer/analyze.wasm'
    bad.rename(work/'missing')
    assert 'viewer/analyze.wasm' in ' '.join(doctor(1)['offlineIssues'])
    (work/'missing').rename(bad)
    helper=base/'bin/censorate-capture'
    helper.chmod(0o640)
    assert 'execute access denied' in ' '.join(doctor(2)['captureIssues'])
    helper.chmod(0o755)
    assert sp.check_output([app,'analyze',base/'sample/traffic.pcap'],env=env)==Path('sample/events.jsonl').read_bytes()
    assert b'Censorate' in sp.check_output([app,'viewer'],env=env)
    print('PASS  Identical ZIP and Debian payloads, no automatic grant, missing asset and denied group checks')
    result=dict(version=version,files=len(contents),payloadsIdentical=True,offlineFrames=48,defaultChecks=preflight)
    if with_device:
        device.OUT=Path('build/installed-device')
        device.OUT.mkdir(parents=True,exist_ok=True)
        with device.lab(work) as (sensor,addr,url):
            exe='/usr/bin/censorate'
            granted=json.loads(device.docker('exec',sensor,exe,'doctor'))
            assert granted['captureChecksPassed']
            denied=sp.run([*device.CLI,'exec','--user','10002:10002',sensor,exe,'doctor'],
                          env=device.ENV,capture_output=True,timeout=10)
            assert denied.returncode==2 and not json.loads(denied.stdout)['captureChecksPassed']
            result.update(grantedChecks=granted,nonmemberDenied=True,
                          mcp=device.mcp(sensor,addr,exe),viewer=device.browser(sensor,addr,url))
            print('PASS  Group access, installed launcher, live MCP, TUI stop, export and reopen')
    # The disposable database is empty of OS packages. Test file lifecycle
    # explicitly, leaving dependency resolution to a real Debian installation.
    sentinel=work/'operator-export.txt'
    sentinel.write_text('operator data')
    sp.run([*dpkg,'--purge','censorate'],check=True)
    assert not app.is_symlink() and not base.exists() and sentinel.read_text()=='operator data'
    result['removed']=True
    output='installed-device' if with_device else 'install'
    Path('build/'+output+'.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS  Purge removed the launcher and runtime, leaving the operator file intact')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--device',action='store_true')
    args=p.parse_args()
    with TemporaryDirectory(dir='build') as tmp:
        check_package(Path(tmp).resolve(),args.device)
