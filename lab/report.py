"""Bundle trusted, fixed lab evidence with the existing offline packet TUI."""
import json
from pathlib import Path
import subprocess

from lab.compatibility import recorded_plan, validate_name
from viewer.build import packet_rows, render

root = Path('build/controller-lab')
profiles = json.loads(Path('lab/controllers.json').read_text())
sessions = []
for name in profiles:
    validate_name(name)
    directory = root/name
    pcap = directory/'services.pcap'
    data = directory/'events.jsonl'
    data.write_bytes(subprocess.check_output(['build/analyze', pcap]))
    results = json.loads((directory/'results.json').read_text())
    assert results['profile'] == name and results['siteEnforcement'] is False
    assert results['transactions'] == [json.loads(s) for s in (directory/'journal.jsonl').read_text().splitlines()]
    plan = recorded_plan(name, directory, results)
    frames = packet_rows(pcap, data)
    assert results['frames'] == len(frames)
    reads = [e for e in results['transactions'] if e['action'] == 'readback']
    assert len(reads) == 10 and len(results['trials']) == 40
    for i, event in enumerate(reads):
        trials = results['trials'][4*i:4*i+4]
        assert all(t['phase'] == event['phase'] for t in trials)
        assert [t['switch']['cookie'] for t in trials] == [101, 102, 103, 104]
        response = next(e for e in reversed(results['transactions'][:event['sequence']-1])
                        if 'result' in e or e['action'] == 'withdraw')
        event['response'] = response.get('result', 'Policy v2')
        event['checks'] = trials
    sessions.append(dict(plan=plan, phases=reads,
                         label=profiles[name]['attribute'], rows=frames))
    if len(sessions) == 1:
        html = render(pcap, data)
        del sessions[0]['rows']  # Reuse the viewer's built-in trace.

panel = Path('lab/report.html').read_text()
panel = panel.replace('/* RUNS */', json.dumps(sessions, separators=(',', ':')).replace('<', '\\u003c'))
assert html.count('</body>') == 1
html = html.replace('</body>', panel + '</body>').replace('Censorate // PCAP terminal', 'Censorate // Controller lab')
(root/'Replay.html').write_text(html)
print('Offline packet review', root/'Replay.html')
