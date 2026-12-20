"""Summarize receipt times for validated live simulation trials and replay v1 on the same windows."""
import argparse
from pathlib import Path
from statistics import median

from .collection_v2 import digest
from .live_ai import atomic_json
from .live_ai_report import evaluate
from .ml import predict_windows
from .native_suite import load
from .sequences import read_rows


def first_warning(predictions, actions, frequency):
    alerts = [p for p in predictions if p['is_anomaly']]
    if not alerts:
        return None
    receipt = min(p['receipt_qpc'] for p in alerts)
    begin = min(a['qpc_before'] for a in actions)
    completed = sum(a['qpc_after'] <= receipt for a in actions)
    return dict(elapsed_ms=(receipt - begin) * 1000 / frequency,
                actions_completed=completed, before_last_action=completed < len(actions))


def summarize(recordings, experiment, *, save=True):
    import joblib

    plan = load(experiment / 'trials.json')
    model_dir = recordings / 'isolation-forest-v2-pilot'
    baseline = recordings / 'isolation-forest-v1/model.joblib'
    if digest(baseline) != load(model_dir / 'report.json')['v1_sha256']:
        raise ValueError('Baseline model changed')
    freeze = load(model_dir / 'freeze.json')
    if (plan['model_sha256'] != freeze['model_sha256'] or plan['threshold'] != freeze['decision_threshold']
            or digest(model_dir / 'model.joblib') != plan['model_sha256']):
        raise ValueError('Candidate differs from trial plan')
    v1 = joblib.load(baseline)
    results, excluded = [], []
    groups = set()
    for trial in plan['trials']:
        if trial['status'] != 'validated':
            excluded.append(trial)
            continue
        root = recordings / trial['group']
        if root.name in groups:
            raise ValueError('Duplicate trial')
        groups.add(root.name)
        audit = evaluate(root, model_dir, save=save)
        if (not audit['validation_passed'] or not audit['all_reference_windows_scored']
                or audit['streaming_settings'] != plan['settings']
                or [s['scenario'] for s in audit['scenarios']] != plan['scenarios']):
            raise ValueError('Audit or scenario coverage differs from trial plan')
        windows = {r['window_id']: r for r in read_rows(root / 'ai-windows.jsonl')}
        for scenario in audit['scenarios']:
            name = scenario['scenario']
            predictions = scenario['predictions']
            actions = read_rows(root / name / 'actions.jsonl')
            frequency = audit['collector']['qpc_frequency']
            first = first_warning(predictions, actions, frequency)
            selected = [windows[p['prediction_id']]['window'] for p in predictions]
            scores = predict_windows(v1, selected)
            results.append(dict(group=root.name, scenario=name, actions=len(actions),
                                duration_ms=(max(a['qpc_after'] for a in actions) -
                                             min(a['qpc_before'] for a in actions)) * 1000 / frequency,
                                scored_windows=len(selected), first_v2_warning=first,
                                v1_replay_alert=any(s['is_anomaly'] for s in scores)))
    totals = {}
    for name in plan['scenarios']:
        rows = [r for r in results if r['scenario'] == name]
        alerts = [r['first_v2_warning'] for r in rows if r['first_v2_warning'] is not None]
        totals[name] = dict(evaluated=len(rows), v1_replay_alerts=sum(r['v1_replay_alert'] for r in rows),
                            v2_alerts=len(alerts), v2_before_last_action=sum(a['before_last_action'] for a in alerts),
                            v2_median_ms_among_alerts=median(a['elapsed_ms'] for a in alerts) if alerts else None)
    return dict(model_sha256=plan['model_sha256'], threshold=plan['threshold'], planned=plan['repeats'],
                validated=len(groups), excluded=excluded, trials=results, summary=totals)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('experiment', type=Path)
    experiment = parser.parse_args().experiment
    result = summarize(experiment.parent, experiment)
    atomic_json(experiment / 'report.json', result)
    print(result['summary'])
    raise SystemExit(0 if result['validated'] == result['planned'] else 1)
