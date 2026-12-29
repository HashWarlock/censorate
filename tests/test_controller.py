"""Native controller profile conformance tests. No daemons or sockets."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from test_graph import rpc
from lab.compatibility import compile_profile, recorded_plan

TARGET = ('Censorate', 'Virtual NAS', '1.0')


class ControllerPlan(unittest.TestCase):
    def setUp(self):
        self.p = json.loads(Path('profiles/filter-id.v1.json').read_text())

    def compile(self, profile, target=TARGET, reject=False):
        with tempfile.TemporaryDirectory(dir='build') as root:
            path = Path(root)/'profile.json'
            path.write_text(profile if isinstance(profile, str) else json.dumps(profile))
            result = subprocess.run(['build/censorate-plan', path, *target], text=True,
                                    capture_output=True, timeout=5)
        if reject:
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertFalse(result.stdout)
            self.assertTrue(result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_independent_inventory(self):
        fixtures = json.loads(Path('lab/controllers.json').read_text())
        for name, fixture in fixtures.items():
            profile = json.loads(Path(f'profiles/{name}.v1.json').read_text())
            plan = self.compile(profile, fixture['inventory'])
            self.assertTrue(plan['labOnly'])
            self.assertEqual(plan['profile'], name)
            self.assertEqual(plan['revision'], fixture['revision'])
            self.assertEqual(plan['rollback'], 'restore-prior')
            self.assertEqual(plan['selectors'], ['NAS-Identifier', 'User-Name', 'Acct-Session-Id',
                                                 'NAS-Port', 'Calling-Station-Id'])
            expected = ({'enterprise': fixture['enterprise'], 'type': fixture['type']}
                        if 'enterprise' in fixture else 'Filter-Id')
            self.assertEqual(plan['roleAttribute'], expected)
            self.assertEqual({v['value']: k for k, v in plan['mappings'].items()}, fixture['provisioned'])

    def test_new_mapping_needs_no_new_code(self):
        self.p.update(revision=7, roleAttribute={'enterprise': 32473, 'type': 201})
        self.p['roles']['Review'] = 'isolated-7'
        plan = self.compile(self.p)
        self.assertEqual(plan['mappings']['Review'], dict(attribute='LabV32473-Role-201', value='isolated-7'))
        self.assertEqual(plan['revision'], 7)

    def test_target_must_match_exactly(self):
        for i in range(len(TARGET)):
            target = list(TARGET)
            target[i] += 'x'
            self.compile(self.p, target, reject=True)
        self.p['target']['subtype'] = 'wireless-controller'
        self.compile(self.p, reject=True)

    def test_no_unsafe_operations(self):
        for key in self.p['capabilities']:
            for bad in (False, 'true', 1):
                caps = dict(self.p['capabilities'], **{key: bad})
                self.compile(dict(self.p, capabilities=caps), reject=True)
        for field, value in [('schema', 'censorate.controller.v2'), ('revision', 0), ('revision', 2.0),
                             ('driver', 'cli'), ('command', 'show'), ('id', '../test'), ('endpoint', 'localhost'),
                             ('secret', 'private'), ('revision', True), ('roleAttribute', 'User-Password')]:
            self.compile(dict(self.p, **{field: value}), reject=True)

    def test_reject_ambiguous_and_malformed(self):
        raw = json.dumps(self.p)
        for bad in [raw.replace('"revision":', '"revision": 2, "revision":'),
                    raw.replace('"roles": {', '"roles": {"Onboarding":"a",'),
                    raw + '\0{}', raw + 'x', raw + ' '*16384, '['*120 + ']'*120, 'null',
                    {'roles': {}}, dict(self.p, roles={'Onboarding': 'deny'})]:
            self.compile(bad, reject=True)

    def test_only_typed_values(self):
        for key, val in [('enterprise', 0), ('enterprise', -1), ('enterprise', 16777216),
                         ('type', 0), ('type', 256), ('type', '1'), ('type', False), ('extra', True)]:
            attr = {'enterprise': 32473, 'type': 1, key: val}
            self.compile(dict(self.p, roleAttribute=attr), reject=True)
        for name in ('a\nb', 'a;b', 'a "b"', '%{request}', 'a\\b', 'onboarding-filter', 'x'*64, ''):
            self.compile(dict(self.p, roles={'Onboarding': 'onboarding-filter', 'Print only': name}), reject=True)


class Compatibility(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'profile.json'
        self.record = Path(tmp.name)/'target.json'
        self.raw = Path('profiles/filter-id.v1.json').read_bytes()
        self.profile = json.loads(self.raw)
        self.target = json.loads(Path('profiles/targets/filter-id.json').read_bytes())

    def command(self, *args, code=0):
        result = subprocess.run(['build/censorate','controllers',*args],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, code, result)
        if code == 1:
            self.assertTrue(result.stderr)
            self.assertFalse(result.stdout)
            return
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def check(self, target, *reasons, raw=None):
        self.path.write_bytes(self.raw if raw is None else raw)
        self.record.write_text(json.dumps(target))
        report = self.command('check', self.path, self.record, code=2 if reasons else 0)
        self.assertEqual(report['schema'], 'censorate.compatibility.v1')
        self.assertEqual(report['status'], 'blocked' if reasons else 'compatible')
        self.assertEqual(report['sha256'], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(report['targetSha256'], hashlib.sha256(self.record.read_bytes()).hexdigest())
        self.assertTrue(report['labOnly'])
        self.assertFalse(report['hardwareVerified'] or report['enforced'])
        self.assertCountEqual([i['code'] for i in report['issues']], reasons)
        if reasons:
            self.assertIsNone(report['plan'])
        else:
            for key in ('sha256', 'targetSha256'):
                self.assertEqual(report['plan'][key],report[key])
        return report

    def test_packaged_examples(self):
        entries = self.command('list')
        self.assertEqual([e['id'] for e in entries], json.loads(Path('profiles/catalog.json').read_bytes()))
        for entry in entries:
            name = entry['id']
            path = Path(f'profiles/{name}.v1.json')
            report = self.command('inspect', path)
            self.assertEqual(report['status'], 'unchecked')
            self.assertIsNone(report['target'])
            self.assertIsNone(report['plan'])
            self.assertEqual(report['sha256'], entry['sha256'])
            target = json.loads(Path(f'profiles/targets/{name}.json').read_bytes())
            plan = self.check(target,raw=path.read_bytes())['plan']
            self.assertEqual(plan['assignValue'],target['roles']['Print only'])
            self.assertEqual(plan['restoreValue'],target['roles']['Onboarding'])

    def test_pin_includes_whitespace_and_exact_revision(self):
        self.check(self.target,'digest_mismatch',raw=self.raw+b' ')
        self.check(self.target,'digest_mismatch','role_mismatch',
                   raw=self.raw.replace(b'printer-filter',b'edited-filter'))
        pin = dict(self.target['profile'], id='unknown', revision=2, sha256='f'*64)
        self.check(dict(self.target,profile=pin),'id_mismatch','revision_mismatch','digest_mismatch')

    def test_identity_and_attribute(self):
        for field in self.target['target']:
            wrong = dict(self.target['target'], **{field:'other'})
            issue = self.check(dict(self.target,target=wrong),'target_mismatch')['issues'][0]
            self.assertEqual(issue['field'],field)
        self.check(dict(self.target,roleAttribute={'enterprise':32473,'type':3}), 'attribute_mismatch')

    def test_new_roles_and_target_superset(self):
        roles = {'Quarantine':'isolated','Employee':'internal','Guest':'visitors'}
        profile = dict(self.profile, roles=roles, revision=42, id='new-vendor')
        raw = json.dumps(profile).encode()
        pin = dict(id='new-vendor', revision=42, sha256=hashlib.sha256(raw).hexdigest())
        target = dict(self.target,profile=pin,roles=dict(roles,Support='extra'),
                      priorRole='Employee',requestedRole='Quarantine')
        plan = self.check(target,raw=raw)['plan']
        self.assertEqual((plan['assignValue'],plan['restoreValue']),('isolated','internal'))
        self.assertNotIn('Support',plan['mappings'])

    def test_missing_rollback_unknown_roles_and_noop(self):
        self.check(dict(self.target,roles={'Print only':'printer-filter'}),'role_missing')
        self.check(dict(self.target,roles={}), 'role_missing', 'role_missing')
        self.check(dict(self.target,priorRole='Unknown',requestedRole='Unknown2'),
                   'unknown_prior','unknown_request')
        self.check(dict(self.target,requestedRole='Onboarding'),'no_change')

    def test_capability_required_on_both_sides(self):
        for cap in self.target['capabilities']:
            caps = dict(self.target['capabilities'], **{cap:False})
            self.check(dict(self.target,capabilities=caps),'target_capability')
            raw = json.dumps(dict(self.profile,capabilities=caps)).encode()
            pin = dict(self.target['profile'],sha256=hashlib.sha256(raw).hexdigest())
            self.check(dict(self.target,profile=pin),'profile_capability',raw=raw)

    def test_malformed_or_untrusted_inputs(self):
        self.path.write_bytes(self.raw)
        for key, value in [('schema','censorate.target.v2'), ('command','apply'), ('priorRole',''),
                           ('roles',{'one':'dup','two':'dup'}),('roles',{str(i):str(i) for i in range(33)}),
                           ('capabilities',dict(self.target['capabilities'],readSessionRole=1)),
                           ('profile',dict(self.target['profile'],sha256='F'*64)),
                           ('profile',dict(self.target['profile'],revision=True))]:
            self.record.write_text(json.dumps(dict(self.target, **{key:value})))
            self.command('check',self.path,self.record,code=1)
        for bad in [b'', b'\xff', b' '*16385, b'\0', b'['*500, b'{}{}',
                    b'{"schema":"x",'+json.dumps(self.target).encode()[1:]]:
            self.record.write_bytes(bad)
            self.command('check',self.path,self.record,code=1)
        self.command('inspect',self.path.parent,code=1)
        self.command('apply',self.path,code=1)
        if hasattr(os, 'mkfifo'):
            fifo = self.path.parent/'fifo'
            os.mkfifo(fifo)
            self.command('inspect',fifo,code=1)

    def test_mcp_is_limited_to_one_fixed_report(self):
        messages = [rpc('initialize',0,protocolVersion='2025-11-25'),
                    '{"jsonrpc":"2.0","method":"notifications/initialized"}',rpc('tools/list',1),
                    rpc('tools/call',2,name='controller_get',arguments={}),
                    rpc('tools/call',3,name='controller_get',arguments={'path':'other'}),
                    rpc('tools/call',4,name='controller_apply',arguments={}),
                    rpc('tools/call',5,name='capture_summary',arguments={})]
        for target, reasons in [(self.target, ()), (dict(self.target,roles={}), ('role_missing','role_missing'))]:
            expected = self.check(target, *reasons)
            out = subprocess.check_output(['build/censorate','mcp','--controller',self.path,
                                           '--target',self.record],input='\n'.join(messages)+'\n',
                                          text=True,timeout=5)
            _,listing,actual,*denied = map(json.loads,out.splitlines())
            tool, = listing['result']['tools']
            self.assertEqual(tool['name'],'controller_get')
            self.assertTrue(tool['annotations']['readOnlyHint'])
            self.assertEqual(actual['result']['structuredContent'],expected)
            self.assertEqual([r['error']['code'] for r in denied],[-32602]*3)

    def test_independent_virtual_switch_can_veto_a_valid_pair(self):
        fixture = json.loads(Path('lab/controllers.json').read_bytes())['filter-id']
        self.assertEqual(compile_profile('filter-id', fixture)['status'], 'compatible')
        for field, value in [('inventory',['Censorate','Virtual NAS','2.0']), ('revision',2),
                             ('attribute','Other'), ('provisioned',{'printer-filter':'Print only'})]:
            with self.assertRaises(ValueError):
                compile_profile('filter-id',dict(fixture, **{field:value}))
        with self.assertRaises(ValueError):
            compile_profile('../filter-id',fixture)

    def test_replay_rejects_a_different_target_or_profile(self):
        directory = self.path.parent
        profile = Path('profiles/filter-id.v1.json')
        target = Path('profiles/targets/filter-id.json')
        report = self.command('check',profile,target)
        plan = report['plan']
        (directory/'plan.json').write_text(json.dumps(plan))
        (directory/'compatibility.json').write_text(json.dumps(report))
        first = dict(action='profile',profile='filter-id',revision=1,sha256=plan['sha256'],
                     targetSha256=plan['targetSha256'])
        self.assertEqual(recorded_plan('filter-id',directory,dict(transactions=[first])),plan)
        for field in ('sha256','targetSha256'):
            forged = dict(first, **{field:'f'*64})
            with self.assertRaises(ValueError):
                recorded_plan('filter-id',directory,dict(transactions=[forged]))
