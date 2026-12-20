"""Extract numeric behavior features from fixed process windows, without identity inputs."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
from .dataset import catalog
from .model import FileEvent

SCHEMA_VERSION = 1
FEATURE_NAMES = (
    'operation_count', 'create_count', 'write_count', 'rename_count', 'delete_count',
    'failed_count', 'unknown_result_count', 'distinct_source_paths',
    'distinct_rename_targets', 'distinct_write_paths', 'repeat_write_fraction',
    'rename_fraction', 'failure_fraction', 'active_span_ms',
)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _microseconds(time):
    delta = time - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def numeric_features(events):
    """Only action, status, normalized path equality and within-window time are inputs."""
    ordered = sorted(events, key=lambda e: e.timestamp)
    if not ordered:
        raise ValueError('Cannot describe an unobserved empty window')
    actions = Counter(e.action for e in ordered)
    writes = [e for e in ordered if e.action == 'write']
    distinct_writes = len({e.path for e in writes})
    n = len(ordered)
    failed = sum(e.success is False for e in ordered)
    values = (
        n, actions['create'], actions['write'], actions['rename'], actions['delete'],
        failed, sum(e.success is None for e in ordered), len({e.path for e in ordered}),
        len({e.target_path for e in ordered if e.action == 'rename'}), distinct_writes,
        (len(writes) - distinct_writes) / len(writes) if writes else 0.0,
        actions['rename'] / n, failed / n,
        (ordered[-1].timestamp - ordered[0].timestamp).total_seconds() * 1000,
    )
    return dict(zip(FEATURE_NAMES, values))


def model_vector(row):
    """The only supported route into a model: never flatten the whole record."""
    features = row['features']
    if set(features) != set(FEATURE_NAMES):
        raise ValueError('Feature schema mismatch')
    values = [features[name] for name in FEATURE_NAMES]
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
        raise ValueError('Model inputs must be finite numbers')
    return values


def extract(rows, window_seconds=1):
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds < 1:
        raise ValueError('window_seconds must be a positive integer')
    width = window_seconds * 1000000
    windows = defaultdict(list)
    for row in rows:
        event = FileEvent.from_dict(row['event'])
        if row['process_instance'] != event.process_instance:
            raise ValueError('Process identity does not match event')
        if not isinstance(row['group_id'], str) or not row['group_id']:
            raise ValueError('Missing group ID')
        index = _microseconds(event.timestamp) // width
        windows[(row['group_id'], event.process_instance, index)].append((event, row))
    result = []
    for (group, instance, index), items in sorted(windows.items()):
        labels = {row['label'] for _, row in items}
        if len(labels) != 1:
            raise ValueError('Mixed labels within a process window need explicit annotation')
        start = EPOCH + timedelta(microseconds=index * width)
        result.append(dict(schema_version=SCHEMA_VERSION, metadata=dict(
            group_id=group, process_instance=instance, label=next(iter(labels)),
            scenarios=sorted({row['scenario'] for _, row in items}),
            provenance=sorted({row.get('provenance','controlled_windows_etw') for _, row in items}),
            window_start_utc=start.isoformat(), window_end_utc=(start+timedelta(seconds=window_seconds)).isoformat(),
            window_seconds=window_seconds, observed_events=len(items)),
            features=numeric_features([event for event, _ in items])))
    return result


def build(recordings, output, window_seconds=1):
    source = catalog(recordings)
    if source['rejected'] or not source['groups']:
        raise ValueError('Source catalog contains rejected groups or no validated data')
    rows = []
    for group in source['groups']:
        with (recordings/group['group_id']/'labeled-events.jsonl').open(encoding='utf-8') as stream:
            rows.extend(json.loads(line) for line in stream if line.strip())
    windows = extract(rows, window_seconds)
    if sum(row['features']['operation_count'] for row in windows) != source['total_events']:
        raise ValueError('Events were lost or duplicated during aggregation')
    features_data = ''.join(json.dumps(row, sort_keys=True)+'\n' for row in windows).encode()
    manifest = dict(schema_version=SCHEMA_VERSION, feature_order=list(FEATURE_NAMES),
        window_seconds=window_seconds, windows=len(windows), events=source['total_events'],
        source_groups=[{k:g[k] for k in ('group_id','source','events','sha256')} for g in source['groups']],
        sha256=hashlib.sha256(features_data).hexdigest(), labels=dict(Counter(row['metadata']['label'] for row in windows)),
        windows_by_scenario=dict(Counter(s for row in windows for s in row['metadata']['scenarios'])),
        limits=['Only nonempty windows are emitted; absence of events does not prove inactivity.',
                'Features describe normalized telemetry, not all OS operations.',
                'Offline normalization may use completions or identity evidence received after event time; window-end availability is not guaranteed.',
                'Paths count distinct names, not physical file identities; renames may increase cardinality.',
                'Failed opens absent from normalized events do not appear in failure counts.',
                'All events in a recording must stay in one data split; no split is assigned.',
                'Only benign labels are available; this is not a trained or evaluated attack detector.'])
    output.mkdir(parents=True, exist_ok=True)
    (output/'features.jsonl').write_bytes(features_data)
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('recordings', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--window-seconds', type=int, default=1)
    args = parser.parse_args()
    manifest = build(args.recordings, args.output, args.window_seconds)
    print(json.dumps({k:manifest[k] for k in ('windows','events','window_seconds','labels','windows_by_scenario')},indent=2))

if __name__ == '__main__': main()
