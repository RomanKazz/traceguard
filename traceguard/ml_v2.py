"""Small preregistered v2 pilot; calibration and previously seen regression data are separate."""
import argparse
from collections import defaultdict
import json
import math
from pathlib import Path

from .collection_v2 import digest, selected_windows, validate_plan
from .features import FEATURE_NAMES, SCHEMA_VERSION, extract, model_vector
from .ml import load_verified, partition, predict_windows
from .native_suite import load


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def calibration_threshold(scores):
    """Fixed pilot policy: suppress calibration alerts, never increase sensitivity."""
    if not scores or any(not math.isfinite(float(s)) for s in scores):
        raise ValueError('Nonempty finite calibration scores required')
    return min(0.0, min(float(s) for s in scores))


def load_collection(project):
    path = project / 'recordings/benign-v2-collection/collection.json'
    state = load(path)
    plan_path = project / 'experiments/benign_v2_collection.json'
    plan = load(plan_path)
    validate_plan(plan)
    if state['plan_sha256'] != digest(plan_path) or state['plan'] != plan:
        raise ValueError('Collection plan changed')
    expected = {p['id']: p for p in plan['profiles'] if p['split'] != 'test'}
    attempts = state['attempts']
    if len(attempts) != len(expected) or {a['profile_id'] for a in attempts} != set(expected):
        raise ValueError('Exactly one validated attempt per non-test profile required')
    if len({a['group_id'] for a in attempts}) != len(attempts):
        raise ValueError('Recording reused across profiles')
    result = defaultdict(list)
    evidence = {str(path.relative_to(project)): digest(path), str(plan_path.relative_to(project)): digest(plan_path)}
    for a in attempts:
        profile = expected[a['profile_id']]
        if a['status'] != 'validated' or a['split'] != profile['split']:
            raise ValueError('Unvalidated capture or split reassignment')
        directory = project / 'recordings' / a['group_id']
        required = ['v2-windows.jsonl', 'native-metadata.json', 'native-audit.json', 'live-ai-report.json', 'ai-windows.jsonl']
        for name in required:
            key = str((directory / name).relative_to(project))
            if a['sha256'].get(key) != digest(directory / name):
                raise ValueError('Missing checksum or changed collection artifact')
        report = load(directory / 'live-ai-report.json')
        for name, checksum in report['source_sha256'].items():
            if digest(directory / name) != checksum:
                raise ValueError('Changed underlying live capture')
        rows = read_rows(directory / 'v2-windows.jsonl')
        if rows != selected_windows(directory, profile, report):
            raise ValueError('Features do not reproduce from validated live windows')
        if len(rows) != a['windows'] or sum(w['features']['operation_count'] for w in rows) != a['events']:
            raise ValueError('Collection count mismatch')
        if any(w['metadata']['group_id'] != a['group_id'] or w['metadata']['label'] != 'benign' for w in rows):
            raise ValueError('Invalid label or group')
        for row in rows: model_vector(row)
        result[profile['split']].extend(rows)
        evidence.update(a['sha256'])
    return result, evidence


def metrics(rows, scores):
    scenarios = defaultdict(list)
    for row, score in zip(rows, scores):
        m = row['metadata']
        for scenario in m['scenarios']:
            scenarios[(m['group_id'], m['process_instance'], scenario)].append(score['is_anomaly'])
    return dict(windows=len(rows), alert_windows=sum(s['is_anomaly'] for s in scores),
                scenarios=len(scenarios), alert_scenarios=sum(any(v) for v in scenarios.values()))


def regression_data(project):
    """Previously inspected data only; no final-test collection and no label inference."""
    directory = project / 'recordings/20261126T222734297Z-liveai'
    report = load(directory / 'live-ai-report.json')
    if not report['validation_passed'] or not report['all_reference_windows_scored']:
        raise ValueError('Invalid benign regression capture')
    evidence = {}
    for name, checksum in report['source_sha256'].items():
        path = directory / name
        if digest(path) != checksum: raise ValueError('Changed regression trace')
        evidence[str(path.relative_to(project))] = checksum
    # Reuse the previous native audit, with live source checksums verified above.
    from .etl import convert
    from .simulation import validate_scenario
    from .model import FileEvent
    audit = load(directory / 'native-audit.json')
    if audit['failures']: raise ValueError('Invalid native regression audit')
    instances = {s['process_instance']: s['scenario'] for s in audit['scenarios']}
    benign = []
    for item in read_rows(directory / 'ai-windows.jsonl'):
        row = item['window']
        if row is not None and row['metadata']['process_instance'] in instances:
            if not item['quality']['eligible_for_model']: raise ValueError('Ineligible regression window')
            row['metadata'].update(label='benign', scenarios=[instances[row['metadata']['process_instance']]])
            benign.append(row)
    if len({r['metadata']['process_instance'] for r in benign}) != 3:
        raise ValueError('Missing benign regression scenario')
    directory = project / 'recordings/20261111T230904503Z'
    if load(directory / 'decoder-summary.json')['events_lost'] != 0:
        raise ValueError('Simulation trace lost events')
    records = read_rows(directory / 'decoded.jsonl')
    normalized, _ = convert(records)
    labeled = []
    for count in (32, 128):
        folder = directory / ('simulation-' + str(count))
        metadata = load(folder / 'simulation-metadata.json')
        chosen, errors = validate_scenario(records, normalized, metadata, read_rows(folder / 'actions.jsonl'), load(folder / 'verification.json'))
        if errors: raise ValueError('Simulation action validation failed: ' + str(errors))
        for event in chosen:
            labeled.append(dict(group_id=directory.name, process_instance=FileEvent.from_dict(event).process_instance,
                                label='simulation', scenario=metadata['scenario'], provenance='bounded_behavior_simulation', event=event))
    simulation = extract(labeled)
    for path in [directory / 'decoded.jsonl', directory / 'decoder-summary.json',
                 *directory.glob('simulation-*/*.json'), *directory.glob('simulation-*/*.jsonl')]:
        evidence[str(path.relative_to(project))] = digest(path)
    return dict(benign_regression=benign, simulation_regression=simulation), evidence


def run(project, output):
    if output.exists(): raise ValueError('Output already exists; frozen experiment will not be overwritten')
    import joblib
    import sklearn
    from sklearn.ensemble import IsolationForest
    config = load(project / 'experiments/isolation_forest_v1.json')
    legacy, _, manifest = load_verified(project / 'recordings', project / 'recordings/features-1s', config)
    old_train, old_test = partition(legacy, config)
    collection, evidence = load_collection(project)
    training = old_train + collection['train']
    calibration = collection['calibration']
    training_groups = {r['metadata']['group_id'] for r in training}
    if training_groups & {r['metadata']['group_id'] for r in calibration + old_test}:
        raise ValueError('Training overlaps evaluation')
    policy = dict(model=config['model'], feature_schema_version=SCHEMA_VERSION, window_seconds=1,
                  feature_order=list(FEATURE_NAMES), train_groups=sorted(training_groups),
                  calibration_groups=sorted({r['metadata']['group_id'] for r in calibration}),
                  threshold_policy='min(0, minimum calibration decision_function); strict score < threshold',
                  regression_policy='Previously inspected benign and simulation traces; never used to fit or select threshold',
                  source_sha256=evidence, legacy_feature_sha256=manifest['sha256'])
    output.mkdir(parents=True)
    (output / 'protocol.json').write_text(json.dumps(policy, indent=2))
    # Write the protocol before fitting or looking at regression scores.
    model = IsolationForest(**config['model']).fit([model_vector(r) for r in training])
    bundle = dict(model=model, feature_order=list(FEATURE_NAMES), feature_schema_version=SCHEMA_VERSION,
                  window_seconds=1, config=config)
    calibration_scores = predict_windows(bundle, calibration)
    threshold = calibration_threshold([s['decision_function'] for s in calibration_scores])
    calibrated = dict(bundle, decision_threshold=threshold)
    joblib.dump(calibrated, output / 'model.joblib')
    (output / 'freeze.json').write_text(json.dumps(dict(model_sha256=digest(output / 'model.joblib'),
        decision_threshold=threshold, protocol_sha256=digest(output / 'protocol.json'),
        final_test_collected=False), indent=2))
    # Regression scoring happens only after fitting and threshold freeze.
    regression, regression_evidence = regression_data(project)
    v1_path = project / 'recordings/isolation-forest-v1/model.joblib'
    v1_sha = digest(v1_path)
    if v1_sha != load(v1_path.parent / 'report.json')['model_sha256']:
        raise ValueError('Changed baseline model')
    models = dict(v1=joblib.load(v1_path), v2_default=bundle, v2_calibrated=calibrated)
    datasets = dict(train=training, calibration=calibration, legacy_benign_regression=old_test, **regression)
    result, predictions = {}, []
    for name, rows in datasets.items():
        result[name] = {}
        for model_name, artifact in models.items():
            scores = predict_windows(artifact, rows)
            result[name][model_name] = metrics(rows, scores)
            predictions.extend(dict(dataset=name, model=model_name, metadata=r['metadata'], **s) for r, s in zip(rows, scores))
    report = dict(experiment='isolation_forest_v2_pilot', model_sha256=digest(output / 'model.joblib'),
                  decision_threshold=threshold, v1_sha256=v1_sha, training_windows=len(training),
                  calibration_windows=len(calibration), metrics=result, final_test_collected=False,
                  regression_source_sha256=regression_evidence, versions=dict(sklearn=sklearn.__version__, joblib=joblib.__version__),
                  deployment_status='research_only_not_selected_for_live_default',
                  limits=['Calibration zero alerts are by construction, not generalization evidence.',
                          'Regression examples were previously inspected; not a blind test.',
                          'Two benign calibration recordings cannot establish a deployment false-positive rate.',
                          'Simulations are not malware; attack recall and prevention remain unmeasured.',
                          'Legacy training uses offline windows; new training uses validated live windows.'])
    (output / 'predictions.jsonl').write_text(''.join(json.dumps(p) + '\n' for p in predictions))
    (output / 'report.json').write_text(json.dumps(report, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path.cwd())
    parser.add_argument('--output', type=Path, default=Path('recordings/isolation-forest-v2-pilot'))
    args = parser.parse_args()
    report = run(args.project.resolve(), args.output.resolve())
    print(json.dumps(dict(threshold=report['decision_threshold'], metrics=report['metrics']), indent=2))


if __name__ == '__main__': main()
