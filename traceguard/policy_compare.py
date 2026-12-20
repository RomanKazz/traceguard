"""Compare fixed waits and early release on the same recorded guest arrivals."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from .etl import convert
from .features import extract, model_vector
from .live_ai import LiveFrames
from .model import windows_path
from .streaming import StreamInvalid, annotation
from .stream_replay import canonical_events, window_key


def compare(directory, *, save=True):
    load = lambda name: json.loads((directory / name).read_text())
    if (directory / 'transport/frames.jsonl').stat().st_size > 128 * 1024 * 1024:
        return compare_capacity(directory, save=save)
    data = (directory / 'transport/frames.jsonl').read_bytes()
    frames = [json.loads(line) for line in data.splitlines() if line.strip()]
    ready = load('transport/ready.json')
    raw = [event for frame in frames for event in frame['events']]
    offline, _ = convert(raw)
    root = windows_path(ready['protected_root']) + '\\'
    offline = [e for e in offline if e['path'].startswith(root) or (e['target_path'] and e['target_path'].startswith(root))]
    reference = {window_key(w): w for w in extract([annotation(directory.name, e) for e in offline])}
    rows, policies = [], {}
    for mode, grace in [('zero', 0), ('fixed', 1), ('early', 1)]:
        consumer = LiveFrames(directory.name, ready, 3, grace, early_complete=mode == 'early')
        windows, failure = [], None
        emitted = {}
        try:
            for frame in frames:
                for item in consumer.accept(frame):
                    windows.append(item)
                    if item['quality']['eligible_for_model']:
                        emitted[window_key(item['window'])] = frame['emitted_qpc']
        except StreamInvalid as exc:
            failure = str(exc)
        eligible = {window_key(w['window']): w for w in windows if w['quality']['eligible_for_model']}
        policies[mode] = (eligible, emitted)
        duplicates = sum(w['quality']['eligible_for_model'] for w in windows) - len(eligible)
        mismatches = [key for key in reference.keys() | eligible.keys()
                      if key not in reference or key not in eligible
                      or model_vector(reference[key]) != model_vector(eligible[key]['window'])]
        events_equal = canonical_events(offline) == canonical_events([e for w in windows for e in w['events']])
        rows.append(dict(mode=mode, completion_grace_seconds=grace, lateness_seconds=3, failure=failure,
                         duplicate_windows=duplicates,
                         reference_windows=len(reference), eligible_windows=len(eligible),
                         mismatched_or_missing_windows=mismatches, events_equal=events_equal,
                         rejected_windows=sum(not w['quality']['eligible_for_model'] for w in windows),
                         rejection_reasons=dict(Counter(r for w in windows for r in w['quality']['reasons'])),
                         full_parity=failure is None and consumer.ended and consumer.stream is not None
                                     and not consumer.stream.windows and not duplicates and events_equal and not mismatches))
    zero, fixed = policies['zero'][0], policies['fixed'][0]
    savings = [(fixed[k]['emitted_qpc'] - zero[k]['emitted_qpc']) * 1000 / ready['qpc_frequency']
               for k in sorted(zero.keys() & fixed.keys())]
    normal_ticks, early_ticks = policies['fixed'][1], policies['early'][1]
    # Publication, not the timestamp of an event inside a batch, bounds host access.
    early_savings = [(normal_ticks[k] - early_ticks[k]) * 1000 / ready['qpc_frequency']
                     for k in sorted(normal_ticks.keys() & early_ticks.keys())]
    report = dict(group_id=directory.name, source_sha256=hashlib.sha256(data).hexdigest(), policies=rows,
                  common_windows_release_savings_ms=savings,
                  early_frame_savings_ms=early_savings,
                  limits=['Same real arrivals, offline replay of policies; not two independent live latency measurements.',
                          'Only eligible windows are compared with offline features; any missing window fails full parity.'])
    if save:
        (directory / 'policy-comparison.json').write_text(json.dumps(report, indent=2))
    return report


def compare_capacity(directory, *, save=True):
    """Bound memory for large failed captures; never load a multi-GB trace at once."""
    ready = json.loads((directory / 'transport/ready.json').read_text())
    policies = []
    for grace in (0, 1):
        consumer = LiveFrames(directory.name, ready, 3, grace)
        failure = None
        try:
            with (directory / 'transport/frames.jsonl').open() as stream:
                for line in stream:
                    consumer.accept(json.loads(line))
        except StreamInvalid as exc:
            failure = str(exc)
        policies.append(dict(completion_grace_seconds=grace, failure=failure,
                             frames_before_failure=consumer.sequence, raw_events_before_failure=consumer.raw_count,
                             stats=dict(consumer.stream.stats) if consumer.stream else {},
                             terminal_frame=consumer.ended))
        del consumer
    report = dict(group_id=directory.name, mode='bounded_capacity_check', policies=policies,
                  offline_parity_checked=False,
                  limits=['Large capture is streamed to test capacity; full offline normalization was not attempted.',
                          'A failed stream invalidates all earlier predictions.'])
    if save:
        (directory / 'policy-comparison.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    print(json.dumps(compare(parser.parse_args().directory), indent=2))
