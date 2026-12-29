"""Native controller profile conformance tests. No daemons or sockets."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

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
