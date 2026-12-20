"""Offline development probe for successful write-then-rename patterns, not an attack detector."""
import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path

from .etl import convert
from .features import extract
from .ml import predict_windows
from .model import FileEvent
from .native_suite import load
from .simulation import validate_scenario


def sequence_features(events, seconds=2):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('Positive finite sequence interval required')
    by_process = defaultdict(list)
    for raw in events:
        event = FileEvent.from_dict(raw)
        by_process[event.process_instance].append(event)
    pairs = []
    peak, peak_without_create = 0, 0
    for instance, values in by_process.items():
        writes, creates = {}, {}
        process_pairs = []
        for e in sorted(values, key=lambda e: e.timestamp):
            # A failed or unknown operation cannot establish a successful sequence.
            if e.success is not True:
                writes.pop(e.path, None)
                creates.pop(e.path, None)
                continue
            if e.action == 'create':
                creates[e.path] = e.timestamp
                writes.pop(e.path, None)
            elif e.action == 'write':
                writes[e.path] = e.timestamp
            elif e.action == 'delete':
                writes.pop(e.path, None); creates.pop(e.path, None)
            elif e.action == 'rename':
                wrote = writes.pop(e.path, None)
                created = creates.pop(e.path, None)
                if wrote is not None and 0 < (e.timestamp - wrote).total_seconds() <= seconds:
                    item = dict(process_instance=instance, path=e.path, target_path=e.target_path,
                                timestamp_utc=e.timestamp.isoformat(),
                                observed_create_before_write=created is not None and created <= wrote,
                                write_to_rename_ms=(e.timestamp - wrote).total_seconds() * 1000)
                    pairs.append(item)
                    process_pairs.append((e.timestamp, item))
                    recent = [p for t, p in process_pairs if 0 <= (e.timestamp - t).total_seconds() <= seconds]
                    peak = max(peak, len({p['path'] for p in recent}))
                    peak_without_create = max(peak_without_create, len({p['path'] for p in recent if not p['observed_create_before_write']}))
                # Do not infer a write or creation history across a rename/replacement.
                writes.pop(e.target_path, None); creates.pop(e.target_path, None)
    return dict(interval_seconds=seconds, write_rename_pairs=len(pairs),
                pairs_with_observed_create=sum(p['observed_create_before_write'] for p in pairs),
                pairs_without_observed_create=sum(not p['observed_create_before_write'] for p in pairs),
                peak_distinct_paths=peak, peak_paths_without_observed_create=peak_without_create,
                exploratory_rule_alert=peak_without_create >= 4, pairs=pairs)


def read_rows(path):
    return [json.loads(s) for s in path.read_text(encoding='utf-8-sig').splitlines() if s.strip()]


def validated_phases(directory, benign):
    records = read_rows(directory / 'decoded.jsonl')
    normalized, stats = convert(records)
    summary_path = directory / ('collector-summary.json' if benign else 'decoder-summary.json')
    summary = load(summary_path)
    if summary.get('events_lost') != 0 or summary.get('failure'):
        raise ValueError('Collector quality failure')
    folders = ('atomic_save', 'batch_reformat') if benign else ('simulation-32', 'simulation-128')
    output = []
    for name in folders:
        folder = directory / name
        metadata = load(folder / ('metadata.json' if benign else 'simulation-metadata.json'))
        if benign and (metadata.get('usage') != 'sequence_development_only' or metadata['scenario'] != name):
            raise ValueError('Wrong benign development provenance')
        actions = read_rows(folder / 'actions.jsonl')
        events, errors = validate_scenario(records, normalized, metadata, actions, load(folder / 'verification.json'),
                                          expected_label='benign' if benign else 'simulation')
        if errors: raise ValueError(name + ': ' + str(errors))
        if any(e['success'] is not True for e in events):
            raise ValueError('Unknown/failed normalized operation in controlled phase')
        output.append(dict(group_id=directory.name, scenario=metadata['scenario'], label=metadata['label'],
                           actions=len(actions), events=events, normalization=stats))
    return output


def evaluate(directory, project):
    import joblib
    sources = [directory, project / 'recordings/20261111T230904503Z']
    phases = validated_phases(sources[0], True) + validated_phases(sources[1], False)
    models, model_hashes = {}, {}
    for name, folder in (('v1', 'isolation-forest-v1'), ('v2_calibrated', 'isolation-forest-v2-pilot')):
        root = project / 'recordings' / folder
        path = root / 'model.joblib'
        model_hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        if model_hashes[name] != load(root / 'report.json')['model_sha256']:
            raise ValueError('Model changed')
        models[name] = joblib.load(path)
    models['v2_default'] = dict(models['v2_calibrated'], decision_threshold=0)
    results, labeled = [], []
    for phase in phases:
        rows = [dict(group_id=phase['group_id'], label=phase['label'], scenario=phase['scenario'],
                     process_instance=FileEvent.from_dict(e).process_instance,
                     provenance='sequence_development', event=e) for e in phase['events']]
        labeled.extend(rows)
        windows = extract(rows)
        scores = {name: predict_windows(model, windows) for name, model in models.items()}
        results.append(dict(group_id=phase['group_id'], scenario=phase['scenario'], label=phase['label'],
                            verified_actions=phase['actions'], normalized_events=len(rows), windows=len(windows),
                            sequence=sequence_features(phase['events']), feature_windows=windows, model_scores=scores))
    source_hashes = {}
    for root in sources:
        paths = [root / 'decoded.jsonl', *root.glob('*summary.json')]
        for name in ('atomic_save', 'batch_reformat', 'simulation-32', 'simulation-128'):
            paths.extend((root / name).glob('*.json'))
            paths.extend((root / name).glob('*.jsonl'))
        for path in paths: source_hashes[str(path.relative_to(project))] = hashlib.sha256(path.read_bytes()).hexdigest()
    report = dict(validation_passed=True, usage='development_not_final_test', scenarios=results, source_sha256=source_hashes,
                  model_sha256=model_hashes,
                  limits=['Offline phase-bounded analysis; setup creates excluded using fixture journals.',
                          'No observed create in this phase does not prove a file existed before monitoring.',
                          'The sequence rule is exploratory, not deployed and not an independent accuracy test.',
                          'Real applications and real malware are not evaluated.',
                          'Fixed two-second interval; failed/unknown operations break pending source sequences; equal timestamps are not ordered.',
                          'Path equality does not establish physical file identity or intent.'])
    (directory / 'sequence-report.json').write_text(json.dumps(report, indent=2))
    (directory / 'sequence-events.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in labeled))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    report = evaluate(args.directory.resolve(), Path.cwd())
    print(json.dumps([dict(scenario=s['scenario'], events=s['normalized_events'], actions=s['verified_actions'],
                           pairs=s['sequence']['write_rename_pairs'], created=s['sequence']['pairs_with_observed_create'],
                           rule=s['sequence']['exploratory_rule_alert'], scores=s['model_scores']) for s in report['scenarios']], indent=2))


if __name__ == '__main__': main()
