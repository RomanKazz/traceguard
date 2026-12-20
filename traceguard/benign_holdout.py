"""Collect the two reserved benign profiles once and compare frozen models on identical windows."""
import argparse
from pathlib import Path

import joblib

from .collection_v2 import digest, selected_windows, validate_plan
from .live_ai import atomic_json, run
from .live_ai_report import evaluate
from .ml import predict_windows
from .ml_v2 import metrics
from .native_suite import load


def experiment(project, capture=False, *, save=True):
    recordings = project / 'recordings'
    output = recordings / 'benign-v2-holdout'
    plan_path = project / 'experiments/benign_v2_collection.json'
    plan = load(plan_path)
    validate_plan(plan)
    v2 = recordings / 'isolation-forest-v2-pilot'
    v1 = recordings / 'isolation-forest-v1'
    freeze = load(v2 / 'freeze.json')
    protocol = load(v2 / 'protocol.json')
    if (digest(v2 / 'protocol.json') != freeze['protocol_sha256']
            or digest(plan_path) != protocol['source_sha256'][str(plan_path.relative_to(project))]):
        raise ValueError('Plan differs from the frozen experiment')
    if (digest(v2 / 'model.joblib') != freeze['model_sha256'] or
            digest(v1 / 'model.joblib') != load(v2 / 'report.json')['v1_sha256']):
        raise ValueError('Model differs from frozen candidate or baseline')
    models = {name: joblib.load(root / 'model.joblib') for name, root in [('v1', v1), ('v2', v2)]}
    if models['v2']['decision_threshold'] != freeze['decision_threshold']:
        raise ValueError('Changed threshold')
    models['v2_default_threshold'] = dict(models['v2'], decision_threshold=0.0)
    profiles = [p for p in plan['profiles'] if p['split'] == 'test']
    state_file = output / 'captures.json'
    if capture:
        output.mkdir(exist_ok=False)
        state = {p['id']: {'status': 'scheduled'} for p in profiles}
        atomic_json(state_file, state)
        for p in profiles:
            attempt = state[p['id']]
            attempt['status'] = 'started'
            atomic_json(state_file, state)
            try:
                group, summary = run(project, v2, benign_suite=True, native_config={
                    k: p[k] for k in ('file_count', 'file_bytes', 'seed')})
                attempt.update(group=group.name, status='failed' if summary['failure'] else 'captured', error=summary['failure'])
            except Exception as exc:
                attempt.update(status='failed', error=str(exc))
            atomic_json(state_file, state)
    state = load(state_file)
    result = dict(plan_sha256=digest(plan_path), freeze=freeze, profiles=[], metrics={})
    all_rows = []
    for profile in profiles:
        attempt = state[profile['id']]
        entry = dict(profile=profile, **attempt)
        result['profiles'].append(entry)
        if attempt['status'] != 'captured':
            continue
        directory = recordings / attempt['group']
        audit = evaluate(directory, v2, save=save)
        if not audit['validation_passed'] or not audit['all_reference_windows_scored']:
            entry.update(status='invalid', errors=audit['errors'])
            continue
        rows = selected_windows(directory, profile, audit)
        entry.update(status='validated', labeled_events=sum(r['metadata']['observed_events'] for r in rows),
                     events_lost=audit['collector']['events_lost'], audit_sha256=digest(directory/'live-ai-report.json'))
        entry['scores'] = []
        for name, model in models.items():
            scores = predict_windows(model, rows)
            entry['scores'].extend(dict(model=name, metadata=r['metadata'], **s) for r, s in zip(rows, scores))
        all_rows.extend(rows)
    result['complete'] = all(p['status'] == 'validated' for p in result['profiles'])
    for name, model in models.items():
        result['metrics'][name] = metrics(all_rows, predict_windows(model, all_rows))
    if save:
        atomic_json(output / 'report.json', result)
        print(result['metrics'], flush=True)
    elif result != load(output / 'report.json'):
        raise ValueError('Benign holdout results changed')
    return result['complete']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', action='store_true', help='Collect once. Default replays saved recordings.')
    raise SystemExit(0 if experiment(Path.cwd(), parser.parse_args().capture) else 1)
