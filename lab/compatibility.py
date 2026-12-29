"""Preflight a private lab run and verify its recorded controller inputs."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess


def validate_name(name):
    if (not re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name)
            or name not in json.loads(Path('profiles/catalog.json').read_bytes())):
        raise ValueError('Only catalogued lab fixtures can run.')


def compile_profile(name, fixture):
    validate_name(name)
    path = Path('profiles') / f'{name}.v1.json'
    target = Path('profiles/targets') / f'{name}.json'
    raw, expected = path.read_bytes(), target.read_bytes()
    result = subprocess.run(['build/censorate', 'controllers', 'check', path, target],
                            stdout=subprocess.PIPE, check=False)
    if result.returncode == 2:
        raise ValueError(json.loads(result.stdout)['issues'])
    result.check_returncode()
    report = json.loads(result.stdout)
    plan = report['plan']
    # A matching pair alone cannot redefine the virtual switch's actual inventory.
    attribute = (dict(enterprise=fixture['enterprise'], type=fixture['type'])
                 if 'enterprise' in fixture else fixture['attribute'])
    vendor, model, software = fixture['inventory']
    if not (report['status'] == 'compatible' and report['labOnly'] and not report['enforced']
            and plan and plan['labOnly'] and plan['driver'] == 'radius-role.v1'
            and plan['profile'] == name and plan['revision'] == fixture['revision']
            and plan['target'] == dict(subtype='wired-access-switch', vendor=vendor,
                                       model=model, software=software)
            and path.read_bytes() == raw and target.read_bytes() == expected
            and plan['sha256'] == hashlib.sha256(raw).hexdigest()
            and plan['targetSha256'] == hashlib.sha256(expected).hexdigest()
            and plan['roleAttribute'] == attribute
            and {row['value']: role for role, row in plan['mappings'].items()} == fixture['provisioned']
            and plan['priorRole'] == 'Onboarding' and plan['requestedRole'] == 'Print only'):
        raise ValueError('Profile does not match the independent controller fixture.')
    return report


def recorded_plan(name, directory, results):
    validate_name(name)
    # Only link to current examples if they are the exact pair used for this run.
    plan = json.loads((directory/'plan.json').read_bytes())
    compatibility = json.loads((directory/'compatibility.json').read_bytes())
    first = results['transactions'][0]
    if (plan['profile'] != name or compatibility['status'] != 'compatible' or compatibility['plan'] != plan
            or first['action'] != 'profile' or first['profile'] != name or first['revision'] != plan['revision']):
        raise ValueError('Recorded profile and plan do not agree.')
    for key, source in [('sha256', f'profiles/{name}.v1.json'), ('targetSha256', f'profiles/targets/{name}.json')]:
        digest = hashlib.sha256(Path(source).read_bytes()).hexdigest()
        if not first[key] == plan[key] == compatibility[key] == digest:
            raise ValueError('Profile or inventory changed. Rerun the lab before creating a replay.')
    return plan


def packet_rows(pcap, events):
    rows = list(map(json.loads, events.read_text(encoding='utf-8').splitlines()))
    data = pcap.read_bytes()
    fmt = '<' if data[0] in (0xd4, 0x4d) else '>'
    i = 24
    for n, row in enumerate(rows, 1):
        size = struct.unpack_from(fmt+'I', data, i+8)[0]
        assert row['size'] == size and row['id'] == n and sum(l['n'] for l in row['layers']) == size
        row['hex'] = data[i+16:i+16+size].hex()
        i += size+16
    assert rows and i == len(data)
    return rows
