"""Collect a preregistered benign scale pilot without touching legacy training data."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .live_ai import atomic_json, run
from .live_ai_report import evaluate
from .native_suite import load


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_plan(plan):
    profiles = plan['profiles']
    if plan['schema_version'] != 1 or plan['window_seconds'] != 1:
        raise ValueError('Unsupported collection schema')
    if {p['split'] for p in profiles} != {'train', 'calibration', 'test'}:
        raise ValueError('Three explicit splits required')
    for key in ('id', 'seed'):
        if len({p[key] for p in profiles}) != len(profiles):
            raise ValueError('Profile IDs and fixture seeds must be unique')
    for p in profiles:
        for key, low, high in (('file_count', 1, 256), ('file_bytes', 1024, 1048576), ('seed', 1, 2147483647)):
            if type(p[key]) is not int or not low <= p[key] <= high:
                raise ValueError('Invalid fixture parameter')


def selected_windows(directory, profile, report):
    """Only validated live windows of the three labeled process lifetimes are data."""
    if not report['validation_passed'] or not report['all_reference_windows_scored']:
        raise ValueError('Capture failed validation or has missing reference scores')
    metadata = load(directory / 'native-metadata.json')
    expected = dict(file_count=profile['file_count'], file_bytes=profile['file_bytes'], fixture_seed=profile['seed'])
    if any(metadata.get(k) != v for k, v in expected.items()):
        raise ValueError('Observed fixture differs from preregistered profile')
    audit = load(directory / 'native-audit.json')
    instances = {s['process_instance']: s['scenario'] for s in audit['scenarios']}
    if None in instances or len(instances) != 3:
        raise ValueError('Three distinct validated process instances required')
    windows = []
    for line in (directory / 'ai-windows.jsonl').read_text().splitlines():
        item = json.loads(line)
        row = item['window']
        if row is None or row['metadata']['process_instance'] not in instances:
            continue
        if not item['quality']['eligible_for_model']:
            raise ValueError('A labeled window is ineligible')
        row['metadata'].update(label='benign', split=profile['split'], profile_id=profile['id'],
                               scenarios=[instances[row['metadata']['process_instance']]],
                               provenance=['windows_native_utilities_live_v2'])
        windows.append(row)
    counts = Counter(s for w in windows for s in w['metadata']['scenarios'])
    if set(counts) != set(instances.values()):
        raise ValueError('Missing scenario windows')
    return windows


def collect(project, plan_path, output):
    plan = json.loads(plan_path.read_text())
    validate_plan(plan)
    output.mkdir(parents=True, exist_ok=True)
    state_path = output / 'collection.json'
    if state_path.exists():
        state = json.loads(state_path.read_text())
        if state['plan_sha256'] != digest(plan_path):
            raise ValueError('Cannot change an active collection plan')
    else:
        state = dict(schema_version=1, plan_sha256=digest(plan_path), plan=plan, attempts=[],
                     final_test_status='not_collected_pending_model_and_threshold_freeze')
        atomic_json(state_path, state)
    # No final-test switch: this collector deliberately cannot consume the test split.
    for profile in plan['profiles']:
        if profile['split'] == 'test':
            continue
        previous = [a for a in state['attempts'] if a['profile_id'] == profile['id']]
        if previous:
            if previous[-1]['status'] != 'validated':
                raise ValueError('Incomplete/failed attempt retained; inspect it before an explicit retry')
            if any(digest(project / name) != value for name, value in previous[-1]['sha256'].items()):
                raise ValueError('Previously validated artifact changed')
            continue
        attempt = dict(profile_id=profile['id'], split=profile['split'], status='started')
        state['attempts'].append(attempt)
        atomic_json(state_path, state)  # Persist assignment BEFORE capture.
        try:
            fixture = {k: profile[k] for k in ('file_count', 'file_bytes', 'seed')}
            directory, summary = run(project, project / 'recordings/isolation-forest-v1', benign_suite=True, native_config=fixture)
            attempt['group_id'] = directory.name
            atomic_json(state_path, state)
            if summary['failure'] is not None:
                raise ValueError(summary['failure'])
            report = evaluate(directory, project / 'recordings/isolation-forest-v1')
            windows = selected_windows(directory, profile, report)
            feature_path = directory / 'v2-windows.jsonl'
            feature_path.write_text(''.join(json.dumps(w) + '\n' for w in windows))
            paths = [feature_path, directory / 'native-metadata.json', directory / 'native-audit.json',
                     directory / 'live-ai-report.json', directory / 'ai-windows.jsonl']
            attempt.update(status='validated', windows=len(windows),
                           events=sum(w['features']['operation_count'] for w in windows),
                           sha256={str(p.relative_to(project)): digest(p) for p in paths})
        except Exception as exc:
            attempt.update(status='failed', error=str(exc))
            atomic_json(state_path, state)
            raise
        atomic_json(state_path, state)
        print(json.dumps(attempt), flush=True)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path.cwd())
    args = parser.parse_args()
    project = args.project.resolve()
    collect(project, project / 'experiments/benign_v2_collection.json', project / 'recordings/benign-v2-collection')


if __name__ == '__main__':
    main()
