"""Reproduce the Windows comparisons and export only the data used by the demo."""
from datetime import datetime, timezone
import ntpath
from statistics import median

from ..collection_v2 import digest
from ..live_ai_report import evaluate
from ..native_suite import load
from ..sequences import read_rows
from .models import fit, frozen, require, score


def metrics(rows, key):
    positive = [r for r in rows if r['simulation']]
    negative = [r for r in rows if not r['simulation']]
    require(positive and negative, 'Comparison needs both classes')
    hits = [r for r in positive if r['first_ms'][key] is not None]
    return dict(detected=len(hits), missed=len(positive)-len(hits),
                timely=sum(key in r['timely'] for r in hits),
                false_alarms=sum(r['first_ms'][key] is not None for r in negative),
                median_ms=median(r['first_ms'][key] for r in hits) if hits else None)


def dominates(values, baseline):
    """No regression on any axis, plus a timing or false-alarm improvement."""
    earlier = values['timely'] - baseline['timely']
    fewer = baseline['false_alarms'] - values['false_alarms']
    return earlier >= 0 and fewer >= 0 and earlier + fewer > 0 and values['detected'] >= baseline['detected']


def paired_results(rows):
    """Compare decisions per run and times only on common detections."""
    same = 0
    differences = []
    for row in rows:
        forest, rule = (row['first_ms'][k] for k in ('forest', 'suffix'))
        same += (forest is None) == (rule is None)
        if row['scenario'] == 'simulation-paced' and forest is not None and rule is not None:
            differences.append(round(rule - forest, 4))
    return dict(same_decisions=same, paced_rule_minus_forest_ms=differences,
                forest_earlier=sum(d > 0 for d in differences), ties=differences.count(0))


def validate_split(attempts, plan, freeze):
    seen = set(freeze['train']['sources'])
    when = datetime.fromisoformat(freeze['frozen_utc'])
    profiles = []
    for trial in attempts:
        group = trial['group']
        require(group not in seen, 'Duplicate session or train/test overlap')
        seen.add(group)
        stamp = datetime.strptime(group, '%Y%m%dT%H%M%S%fZ-liveai').replace(tzinfo=timezone.utc)
        require(stamp > when, 'Test predates the model freeze')
        require(len(profiles) < len(plan['test']) and trial['profile'] == plan['test'][len(profiles)],
                'Unexpected test profile')
        if not trial['error']:
            profiles.append(trial['profile'])
    require(profiles == plan['test'], 'Incomplete prospective study')


def decision_times(points, alert, threshold):
    first = {}
    for method in ('suffix','lr14','lr17','forest'):
        first[method] = min((p['tick'] for p in points if p[method] >= threshold), default=None)
    first['v2'] = min((p['tick'] for p in points if p['anomaly']), default=None)
    first['rapid'] = alert['receipt_qpc'] if alert else None
    urgent = first['rapid'] if alert and alert['warning']['priority'] == 'urgent' else None
    first['priority'] = min((q for q in (urgent, first['v2']) if q is not None), default=None)
    return first


def matched_rows(folder, trial, audit, plan, models):
    frequency = audit['collector']['qpc_frequency']
    windows = {w['window_id']: w for w in read_rows(folder/'ai-windows.jsonl') if w['quality']['eligible_for_model']}
    acks = read_rows(folder/'prediction-receipts.jsonl')
    # Guest acknowledgements contain the exact JSON received, including all challengers.
    inputs = [windows[a['prediction_id']] for a in acks]
    expected = score(models, plan, inputs)
    points = {}
    for a, scored, item in zip(acks, expected, inputs):
        prediction = a['prediction']
        require(prediction['comparison'] == scored, 'Live challenger scores differ from refit')
        f = item['window']['features']
        points[a['prediction_id']] = dict(tick=a['receipt_qpc'], v2=prediction['decision_function'],
                                           anomaly=prediction['is_anomaly'], writes=f['write_count'],
                                           renames=f['rename_count'], paths=f['distinct_source_paths'], **scored)
    warnings = {(a['warning']['pid'], a['warning']['process_start_qpc']):a for a in audit['rapid_receipts']}
    require(len(warnings) == len(audit['rapid_receipts']), 'Repeated process alert')
    native = trial['profile'] in ('native','utilities')
    if native:
        meta = load(folder/'native-metadata.json')
        require(plan['native_profile'] == dict(file_count=meta['file_count'], file_bytes=meta['file_bytes'],
                                               seed=meta['fixture_seed']), 'Wrong native workload')
        require((meta.get('suite') == 'additional_utilities') == (trial['profile'] == 'utilities'), 'Wrong suite')
        runs = {run['scenario']:run for run in meta['runs']}
    else:
        require([r['scenario'] for r in audit['scenarios']] == plan['scenarios'], 'Missing mixed workload')
    used = set()
    for scenario in audit['scenarios']:
        name = scenario['scenario']
        sim = name.startswith('simulation-')
        require(scenario['label'] == ('simulation' if sim else 'benign'), 'Unexpected label')
        if native:
            run = runs[name]
            begin, end = run['qpc_before'], run['qpc_after']
            ids = [ident for ident, w in windows.items() if w['pid'] == run['pid']]
            actions = []
        else:
            run = load(folder/name/('simulation-metadata.json' if sim else 'metadata.json'))
            actions = read_rows(folder/name/'actions.jsonl')
            begin = min(a['qpc_before'] for a in actions)
            end = max(a['qpc_after'] for a in actions)
            ids = [p['prediction_id'] for p in scenario['predictions']]
            if name in ('batch_export','batch_convert'):
                delay = 200 if trial['profile'] == name.replace('batch_', 'slow_') else 0
                require(run['delay_ms'] == delay and end-begin >= 31 * delay * frequency / 1000, 'Wrong pace')
                require(all((a['target_path'] == a['path']+'.md') == (name == 'batch_export')
                            for a in actions if a['action'] == 'rename'), 'Incorrect filename transformation')
        require(ids and len(set(ids)) == len(ids) and not used.intersection(ids), 'Incomplete or repeated attribution')
        used.update(ids)
        instances = {(windows[i]['pid'], windows[i]['process_start_qpc']) for i in ids}
        require(len(instances) == 1 and next(iter(instances))[0] == run['pid'], 'Ambiguous process lifetime')
        alert = warnings.pop(next(iter(instances)), None)
        if alert:
            require(all(begin <= e['write_qpc'] <= e['end_qpc'] <= end
                        for e in alert['warning']['evidence']), 'Rule fired on setup')
        series = sorted((points[i] for i in ids), key=lambda p:p['tick'])
        first = decision_times(series, alert, plan['threshold'])
        require(begin <= end and all(q is None or q >= begin for q in first.values()), 'Invalid guest clock')

        def ms(q):
            return round((q-begin)*1000/frequency, 4) if q is not None else None

        yield dict(group=folder.name, profile=trial['profile'], scenario=name, simulation=sim,
                   image=ntpath.basename(run['image_path']), pid=run['pid'], duration_ms=ms(end),
                   first_ms={k:ms(q) for k,q in first.items()},
                   timely=[k for k,q in first.items() if q is not None and q < end],
                   windows=[dict(ms=ms(p['tick']), **{k:v for k,v in p.items() if k != 'tick'}) for p in series],
                   actions=[[ms(a['qpc_after']),a['action']] for a in actions])
    require(not warnings, 'Alert without a measured process')


def compare(project, out):
    _, plan = frozen(project, out)
    freeze = load(out/'freeze.json')
    models, info = fit(project, plan)
    require(info == freeze['train'], 'Training evidence differs from the freeze')
    state = load(out/'captures.json')
    require(state['freeze_sha256'] == digest(out/'freeze.json'), 'Freeze changed')
    validate_split(state['attempts'], plan, freeze)
    root = project/'recordings'
    rows, excluded = [], []
    for trial in state['attempts']:
        folder = root/trial['group']
        consumer = load(folder/'consumer-summary.json')
        require(consumer['comparison'] == plan['id'] and consumer['model_sha256'] == plan['reference_sha256']
                and consumer['streaming_settings'] == dict(lateness_seconds=3, completion_grace_seconds=1,
                                                             early_complete=True, rapid=True, prioritize=True),
                'Unexpected comparison, model or release settings')
        if trial['error']:
            require(consumer['predictions_revoked'] and consumer['failure'] == trial['error'],
                    'Excluded capture without recorded failure')
            excluded.append(trial)
            continue
        require(digest(folder/'live-ai-report.json') == trial['audit_sha256'], 'Audit changed')
        audit = evaluate(folder, root/plan['reference'], save=False)
        require(audit['validation_passed'] and audit['all_reference_windows_scored']
                and audit == load(folder/'live-ai-report.json'), 'Failed ETW audit')
        rows.extend(matched_rows(folder, trial, audit, plan, models))
    totals = {key:metrics(rows, key) for key in plan['models']}
    require(len(rows) == 39 and sum(r['simulation'] for r in rows) == 12, 'Missing test cases')
    return dict(train=info, excluded=excluded, methods=totals, cases=rows, paired=paired_results(rows),
                better_than_priority=[k for k,m in totals.items() if dominates(m, totals['priority'])],
                v2_threshold=load(root/plan['reference']/'freeze.json')['decision_threshold'],
                threshold=plan['threshold'], sessions=len(plan['test']))
