"""Compare waiting policies on recorded REAL delivery times, without fitting ML."""
import json
import hashlib
from pathlib import Path
from .live_ai import LiveFrames
from .streaming import StreamInvalid
from .stream_replay import canonical_events, window_key
from .features import model_vector

GROUPS = ('20261111T233210866Z-liveai', '20261111T233428507Z-liveai', '20261111T233512403Z-liveai')


def run(root=Path('recordings')):
    results = []
    for group in GROUPS:
        directory = root / group
        ready = json.loads((directory / 'transport/ready.json').read_text())
        data = (directory / 'transport/frames.jsonl').read_bytes()
        frames = [json.loads(line) for line in data.splitlines() if line.strip()]
        original = [json.loads(line) for line in (directory / 'ai-windows.jsonl').read_text().splitlines()]
        expected_events = canonical_events([e for w in original for e in w['events']])
        expected = {window_key(w['window']): w for w in original if w['quality']['eligible_for_model']}
        for lateness in (1, 2, 3):
            for grace in (0, 1):
                consumer = LiveFrames(group, ready, lateness, grace)
                windows, failure = [], None
                try:
                    for frame in frames:
                        windows.extend(consumer.accept(frame))
                except StreamInvalid as exc:
                    failure = str(exc)
                observed = {window_key(w['window']): w for w in windows if w['quality']['eligible_for_model']}
                parity = (failure is None and consumer.ended and not consumer.stream.windows
                          and canonical_events([e for w in windows for e in w['events']]) == expected_events
                          and set(observed) == set(expected)
                          and all(model_vector(observed[k]['window']) == model_vector(expected[k]['window']) for k in expected))
                savings = [(expected[k]['emitted_qpc'] - observed[k]['emitted_qpc']) * 1000 / ready['qpc_frequency']
                           for k in expected.keys() & observed.keys()] if parity else []
                row = dict(group=group, lateness_seconds=lateness, completion_grace_seconds=grace,
                           parity_passed=parity, failure=failure, eligible_windows=len(observed),
                           window_release_savings_ms=savings, source_sha256=hashlib.sha256(data).hexdigest())
                results.append(row)
                print(json.dumps(row), flush=True)
    passing = [(l,g) for l in (1,2,3) for g in (0,1)
               if all(r['parity_passed'] for r in results if (r['lateness_seconds'],r['completion_grace_seconds']) == (l,g))]
    selected = min(passing, key=lambda pair: (sum(pair), -pair[0])) if passing else None
    report = dict(results=results, selected=selected,
                  selection='Minimum total wait among policies preserving all three calibration captures; prefer larger delivery allowance on ties.',
                  limits=['Recorded arrivals; savings describe window release, not measured new live round-trip latency.',
                          'These captures are calibration data; verify selected policy on a new live capture.',
                          'Window width, features, model and decision threshold are unchanged.'])
    output = root / 'latency-sweep-v1'
    output.mkdir(exist_ok=True)
    (output / 'report.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    print('SELECTED=' + json.dumps(run()['selected']))
