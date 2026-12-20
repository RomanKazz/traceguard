"""Audit online feature preparation using ETL events and SYNTHETIC arrivals."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .etl import convert
from .features import extract, model_vector
from .ml import predict_windows
from .model import windows_path
from .native_suite import load
from .streaming import FeatureStream, StreamInvalid, annotation


def window_key(window):
    meta = window['metadata']
    return meta['process_instance'], meta['window_start_utc']


def canonical_events(events):
    return Counter(json.dumps(e, sort_keys=True) for e in events)


def frequency_for(directory):
    paths = [directory / 'native-metadata.json', directory / 'edit/metadata.json',
             directory / 'simulation-32/simulation-metadata.json']
    for path in paths:
        if path.exists():
            return load(path)['qpc_frequency']
    raise ValueError('No measured guest QPC frequency in source recording')


def arrivals(records, frequency, profile):
    def delay(row):
        if profile == 'ordered_100ms':
            return frequency // 10
        if profile == 'buffered_jitter':
            # Simulated batches: 0..2.75 s delay, preserving source order at equal QPC.
            return ((row['qpc'] // (frequency // 4)) % 12) * (frequency // 4)
        raise ValueError('Unknown arrival simulation profile')
    return sorted((row['qpc'] + delay(row), i, row) for i, row in enumerate(records))


def replay_group(directory, profile, config, bundle):
    decoder = load(directory / 'decoder-summary.json')
    if decoder.get('events_lost') != 0:
        raise ValueError('Source has losses or missing loss evidence')
    data = (directory / 'decoded.jsonl').read_bytes()
    records = [json.loads(line) for line in data.decode('utf-8-sig').splitlines() if line.strip()]
    frequency = frequency_for(directory)
    anchor = min(records, key=lambda row: row['qpc'])
    subject = FeatureStream(directory.name, config['protected_root'], frequency, anchor['qpc'],
                            anchor['timestamp_utc'], lateness_seconds=config['lateness_seconds'],
                            completion_grace_seconds=config['completion_grace_seconds'],
                            window_seconds=config['window_seconds'])
    windows, predictions = [], []

    def consume(batch):
        for item in batch:
            windows.append(item)
            # Score at emission, using only this already closed quality-approved window.
            if item['quality']['eligible_for_model']:
                predictions.append(dict(metadata=item['window']['metadata'], emitted_qpc=item['emitted_qpc'],
                                        **predict_windows(bundle, [item['window']])[0]))

    scheduled = arrivals(records, frequency, profile)
    tick_step = frequency * config['tick_ms'] // 1000
    if tick_step <= 0:
        raise ValueError('Tick interval must be positive and at least one QPC tick')
    next_tick = anchor['qpc']
    failure = None
    try:
        for received, _, row in scheduled:
            # Arrivals at a tick are inserted first. The lateness bound is strict.
            while next_tick < received:
                consume(subject.advance(next_tick))
                next_tick += tick_step
            consume(subject.push(row, received))
        end = max(scheduled[-1][0], max(r['qpc'] for r in records) +
                  (config['window_seconds'] + config['completion_grace_seconds'] +
                   config['lateness_seconds'] + 1) * frequency)
        while next_tick <= end:
            consume(subject.advance(next_tick))
            next_tick += tick_step
    except StreamInvalid as exc:
        failure = str(exc)
        # Scores can have been published earlier. The terminal invalid status revokes
        # their eligibility; do not report them as accepted predictions of this run.
        for prediction in predictions:
            prediction['revoked'] = True
    normalized, offline_stats = convert(records)
    root = windows_path(config['protected_root']) + '\\'
    expected = [e for e in normalized if e['path'].startswith(root)
                or (e['target_path'] and e['target_path'].startswith(root))]
    expected_windows = extract([annotation(directory.name, e) for e in expected], config['window_seconds'])
    expected_map = {window_key(w): w for w in expected_windows}
    observed_events = [e for item in windows for e in item['events']]
    actual_map = {window_key(item['window']): item['window'] for item in windows if item['window'] is not None}
    duplicate_windows = sum(item['window'] is not None for item in windows) - len(actual_map)
    feature_mismatches = [key for key in expected_map.keys() | actual_map.keys()
                          if key not in expected_map or key not in actual_map
                          or model_vector(expected_map[key]) != model_vector(actual_map[key])]
    expected_scores = {window_key(w): score for w, score in zip(expected_windows, predict_windows(bundle, expected_windows))}
    score_mismatches = [window_key(dict(metadata=p['metadata'])) for p in predictions
                        if window_key(dict(metadata=p['metadata'])) not in expected_scores
                        or abs(p['decision_function'] - expected_scores[window_key(dict(metadata=p['metadata']))]['decision_function']) > 1e-12
                        or p['is_anomaly'] != expected_scores[window_key(dict(metadata=p['metadata']))]['is_anomaly']]
    before, after = canonical_events(expected), canonical_events(observed_events)
    reasons = Counter(reason for item in windows for reason in item['quality']['reasons'])
    result = dict(group_id=directory.name, profile=profile, arrival_times='synthetic_not_measured',
                  source_sha256=hashlib.sha256(data).hexdigest(), qpc_frequency=frequency,
                  raw_events=len(records), offline_normalization=offline_stats,
                  scoped_offline_events=len(expected), scoped_stream_events=len(observed_events),
                  events_missing_vs_offline=sum((before - after).values()),
                  events_extra_vs_offline=sum((after - before).values()),
                  offline_windows=len(expected_windows), stream_windows=len(actual_map),
                  emitted_quality_records=len(windows), model_scored_windows=len(predictions),
                  duplicate_feature_windows=duplicate_windows,
                  quality_rejections=dict(reasons), feature_mismatches=feature_mismatches,
                  score_mismatches=score_mismatches, stream_stats=dict(subject.stats), failure=failure,
                  parity_passed=failure is None and before == after and not feature_mismatches
                                and not score_mismatches and not duplicate_windows)
    return result, windows, predictions


def run(recordings, model_dir, config_path, output):
    import joblib
    config = load(config_path)
    model_bytes = (model_dir / 'model.joblib').read_bytes()
    digest = hashlib.sha256(model_bytes).hexdigest()
    if digest != load(model_dir / 'report.json')['model_sha256']:
        raise ValueError('Frozen local model checksum mismatch')
    bundle = joblib.load(model_dir / 'model.joblib')
    output.mkdir(parents=True, exist_ok=True)
    results = []
    for group in config['groups']:
        for profile in config['profiles']:
            result, windows, predictions = replay_group(recordings / group, profile, config, bundle)
            results.append(result)
            dest = output / group / profile
            dest.mkdir(parents=True, exist_ok=True)
            for name, rows in [('windows.jsonl', windows), ('predictions.jsonl', predictions)]:
                (dest / name).write_text(''.join(json.dumps(r) + '\n' for r in rows), encoding='utf-8')
            print(json.dumps({k: result[k] for k in ('group_id', 'profile', 'scoped_stream_events',
                                                     'model_scored_windows', 'parity_passed', 'failure')}), flush=True)
    unchanged = hashlib.sha256((model_dir / 'model.joblib').read_bytes()).hexdigest() == digest
    if not unchanged:
        raise ValueError('Frozen model changed during replay')
    report = dict(experiment=config['name'], config=config, model_sha256=digest, model_refit=False,
                  model_unchanged_after_replay=unchanged,
                  all_parity_passed=all(r['parity_passed'] for r in results), results=results,
                  limits=['Replay of saved ETL events; arrival times and ticks are synthetic.',
                          'This verifies causal processing and parity, not live detector latency or attack recall.',
                          'All protected-tree activity is included, including simulation setup; not the prior phase-filtered ML benchmark.',
                          'Only processes started within the trace; no snapshot support in this streaming version.',
                          'A late event, loss notification or capacity error invalidates the stream, including prior predictions.',
                          'Window quality gates suppress inference on unresolved operations and identities.',
                          'Three seconds of reordering plus one second of completion grace delay inference intentionally.'])
    (output / 'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recordings', type=Path, default=Path('recordings'))
    parser.add_argument('--model', type=Path, default=Path('recordings/isolation-forest-v1'))
    parser.add_argument('--config', type=Path, default=Path('experiments/stream_replay_v1.json'))
    parser.add_argument('--output', type=Path, default=Path('recordings/stream-replay-v1'))
    args = parser.parse_args()
    report = run(args.recordings, args.model, args.config, args.output)
    return 0 if report['all_parity_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
