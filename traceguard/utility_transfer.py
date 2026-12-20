"""Capture and audit xcopy, sort, makecab and expand with the frozen v2 model."""
import argparse
from pathlib import Path

import joblib

from .collection_v2 import digest
from .live_ai import atomic_json, run
from .live_ai_report import evaluate
from .ml import predict_windows
from .native_suite import load
from .sequences import read_rows


def experiment(project, capture=False, *, save=True):
    root = project / 'recordings'
    output = root / 'utility-transfer'
    if capture:
        output.mkdir(exist_ok=True)
    plan_path = project / 'experiments/utility_transfer.json'
    plan = load(plan_path)
    model = root / plan['model']
    baseline = root / 'isolation-forest-v1/model.joblib'
    model_hash = digest(model / 'model.joblib')
    if (model_hash != load(model / 'freeze.json')['model_sha256']
            or digest(baseline) != load(model / 'report.json')['v1_sha256']):
        raise ValueError('Changed frozen model')
    index = output / 'captures.json'
    state = load(index) if index.exists() else dict(plan_sha256=digest(plan_path), model_sha256=model_hash, attempts=[])
    if state['plan_sha256'] != digest(plan_path) or state['model_sha256'] != model_hash:
        raise ValueError('Changed experimental design')
    if capture:
        for config in plan['profiles']:
            prior = [a for a in state['attempts'] if a['profile'] == config]
            if any(a['status'] == 'captured' for a in prior):
                continue
            if prior and prior[-1]['status'] == 'started':
                raise ValueError('Resolve interrupted capture before resuming')
            attempt = dict(profile=config, status='started')
            state['attempts'].append(attempt)
            atomic_json(index, state)
            directory, summary = run(project, model, benign_suite=True, native_config=config, additional_utilities=True)
            attempt.update(group=directory.name, status='failed' if summary['failure'] else 'captured', error=summary['failure'])
            atomic_json(index, state)
            if summary['failure']:
                raise ValueError(summary['failure'])
    v1 = joblib.load(baseline)
    results = []
    audits = {}
    for attempt in state['attempts']:
        if attempt['status'] != 'captured':
            continue
        group = root / attempt['group']
        native = load(group / 'native-metadata.json')
        profile = dict(file_count=native['file_count'], file_bytes=native['file_bytes'], seed=native['fixture_seed'])
        if profile != attempt['profile'] or native.get('suite') != 'additional_utilities':
            raise ValueError('Fixture mismatch')
        report = evaluate(group, model, save=save)
        if not report['validation_passed'] or not report['all_reference_windows_scored']:
            raise ValueError('Incomplete or invalid trace: ' + str(report['errors']))
        audits[group.name] = dict(report_sha256=digest(group/'live-ai-report.json'),
                                 events_lost=report['collector']['events_lost'],
                                 all_reference_windows_scored=report['all_reference_windows_scored'])
        windows = [item['window'] for item in read_rows(group/'ai-windows.jsonl') if item['quality']['eligible_for_model']]
        instances = {s['scenario']: s['process_instance'] for s in load(group/'native-audit.json')['scenarios']}
        for scenario in report['scenarios']:
            selected = [w for w in windows if w['metadata']['process_instance'] == instances[scenario['scenario']]]
            if len(selected) != scenario['scored_windows'] or not selected:
                raise ValueError('Missing scoring windows')
            results.append(dict(group=group.name, profile=profile, scenario=scenario['scenario'],
                                windows=len(selected), events=scenario['normalized_events'], outputs=scenario['observed_outputs'],
                                v1=any(p['is_anomaly'] for p in predict_windows(v1, selected)),
                                v2=scenario['model_false_positive'], mass_change=scenario['mass_change_alerts'] > 0))
    complete = all(sum(r['profile'] == p and r['scenario'] == name for r in results) == 1
                   for p in plan['profiles'] for name in plan['scenarios'])
    report = dict(complete=complete, audits=audits, baseline_sha256=digest(baseline), model_sha256=model_hash, attempts=state['attempts'], scenarios=results,
                  totals={key:sum(row[key] for row in results) for key in ('v1','v2','mass_change','windows','events')})
    if save:
        atomic_json(output/'report.json', report)
        print(report['totals'])
    elif report != load(output / 'report.json'):
        raise ValueError('Additional utility results changed')
    return complete


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', action='store_true')
    raise SystemExit(0 if experiment(Path.cwd(), parser.parse_args().capture) else 1)
