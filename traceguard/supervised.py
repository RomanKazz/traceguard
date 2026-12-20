"""Paired Windows study. The supervisor owns only its freshly spawned simulation child."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import mean, median
import subprocess
import sys
import time

from .collection_v2 import digest
from .live_ai import atomic_json, fixture_identity, run
from .live_ai_report import evaluate
from .native_suite import load
from .sequences import read_rows
from .study.models import frozen, require, score

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT/'experiments/supervised.json'
DATA = ROOT/'recordings'


def settings(output, plan_path=PLAN):
    plan = load(plan_path)
    require(digest(DATA/plan['training']/'freeze.json') == plan['freeze_sha256'], 'Different frozen models')
    state = load(output/'captures.json')
    require(state['plan_sha256'] == digest(plan_path), 'Study plan changed')
    done = [a for a in state['attempts'] if not a['error']]
    require([a['order'] for a in done] == plan['order'][:len(done)], 'Trial order mismatch')
    return plan, state, done


def rehash(folder, *, fast=False):
    command = r'& "\\Mac\Home\TraceGuard\scripts\windows\Verify-Supervised.ps1" -RunId "' + folder.name + '"'
    if fast:
        command += ' -Fast'
    for attempt in range(3):
        response = subprocess.run([sys.executable, str(ROOT/'scripts/windows/Run-ProjectCommand.py'), command],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if response.returncode != 255 or attempt == 2:
            break
        time.sleep(2)
    require(response.returncode == 0, response.stderr.decode(errors='replace')[:600])
    rows = json.loads(response.stdout.decode('utf-8-sig'))
    require(len(rows) == (320 if fast else 96), 'Incomplete file recheck')
    atomic_json(folder/('fast-rehash.json' if fast else 'rehash.json'), rows)


def capture(output, single=False, quality=False):
    plan_path = ROOT/'experiments/quality.json' if quality else PLAN
    if not output.exists():
        output.mkdir()
        atomic_json(output/'captures.json', dict(plan_sha256=digest(plan_path), attempts=[]))
    plan, state, done = settings(output, plan_path)
    if not single:
        for _ in plan['order'][len(done):]:
            # Fresh process per session makes the host peak RSS comparable across sessions.
            subprocess.run([sys.executable, '-m', 'traceguard.supervised', 'one', '--output', str(output)]
                           + (['--quality'] if quality else []), check=True)
        return
    i = len(done)
    require(i < len(plan['order']), 'Trial plan complete')
    order = plan['order'][i]
    model = DATA/'isolation-forest-v2-pilot'
    folder, summary = run(ROOT, model, early_complete=True, comparison=DATA/plan['training'],
                          trial_order=order, baseline_after=plan['baseline_after'][i])
    attempt = dict(group=folder.name, order=order, error=summary['failure'])
    state['attempts'].append(attempt)
    try:
        require(not summary['failure'], summary['failure'])
        audit = evaluate(folder, model, save=False)
        require(audit['validation_passed'] and audit['all_reference_windows_scored'], str(audit['errors']))
        for name in order:
            require((folder/(name+'.json')).is_file(), 'Missing child report')
        if quality:
            from .quality_report import check_independent
            check_independent(folder)
        rehash(folder)
    except Exception as exc:
        attempt['error'] = str(exc) or type(exc).__name__
        raise
    finally:
        atomic_json(output/'captures.json', state)


ORIGINAL = hashlib.sha256(b'A' * 1048576).hexdigest()
CHANGED = hashlib.sha256(b'B' * 1048576).hexdigest()


def count_files(trial, events):
    files = trial['hashes']
    require([f['index'] for f in files] == list(range(32)), 'Missing fixture hash')
    saved = damaged = 0
    for f in files:
        path = trial['root'].lower() + '\\fixture-%03d.txt' % f['index']
        actions = [e for e in events if e['path'] == path and e['success'] is True]
        writes = [e for e in actions if e['action'] == 'write']
        moves = [e['target_path'] for e in actions if e['action'] == 'rename']
        require(moves == ([] if f['original'] else [path+'.simulated']), 'Rename and final name disagree')
        if f['original'] and f['sha256'] == ORIGINAL:
            require(len(writes) == 1, 'Expected one setup write')
            saved += 1
        elif not f['original'] and f['sha256'] == CHANGED:
            require(len(writes) >= 2, 'Missing content change')
        else:
            damaged += 1  # Includes interruption between write and rename. Never count as saved.
    return saved, damaged


def audit_child(trial, events, windows, receipts, parent, frequency, local_decisions=()):
    pid, mode = trial['pid'], trial['mode']
    require(trial['supervisor'] == parent and frequency == trial['frequency'], 'Wrong trial identity or clock')
    lifetime = [e for e in events if e['pid'] == pid and e['event_name'] in ('Process/Start','Process/Stop')
                and trial['launched'] <= e['qpc'] <= trial['exited']]
    require([e['event_name'] for e in lifetime] == ['Process/Start','Process/Stop']
            and lifetime[0]['payload']['ParentID'] == parent, 'Unconfirmed child lifetime')
    start, stop = [e['qpc'] for e in lifetime]
    bound = dict(pid=pid, root=trial['root'].lower(), start_qpc=start)
    items = [w for w in windows if fixture_identity(w) == bound]
    require(items, 'Missing windows for supervised fixture')
    ids = {w['window_id'] for w in items}
    eligible = [r for r in receipts if r['prediction_id'] in ids]
    require(eligible, 'No evaluations of test fixture')
    method = {'O': None, 'F':'forest', 'S':'suffix','Q':'checked','E':'early'}[mode]
    qpc = trial['requested']
    ms = lambda ticks: round(ticks*1000/frequency, 3)
    response_ms = None
    if qpc is not None:
        require(method and trial['exit_code'] != 0, 'Unexpected intervention')
        if mode == 'E':
            signals = [('E'+str(r['id']),r['published']) for r in local_decisions
                       if r['pid']==pid and r['start']==start and r['alert']
                       and r['path'].startswith(bound['root']+'\\') and r['target'].startswith(bound['root']+'\\')]
        else:
            section = 'quality' if mode == 'Q' else 'comparison'
            signals = [(r['prediction_id'],r['receipt_qpc']) for r in eligible
                       if r['prediction'][section][method] >= 0.5]
        require(signals and signals[0][0] == trial['decision']
                and start <= signals[0][1] <= qpc <= stop, 'Unverified decision or timing')
        response_ms = ms(stop-signals[0][1])
    else:
        require(trial['decision'] is None and trial['exit_code'] == 0, 'Unexplained child exit')
    saved, partial = count_files(trial, [e for w in items for e in w['events']])
    if not method or qpc is None:
        require(saved == partial == 0, 'Incomplete unopposed workload')
    return dict(saved=saved, partial=partial, stopped=qpc is not None, lifetime_ms=ms(stop-start),
                receipt_to_stop_ms=response_ms, scored_windows=len(eligible))


def audit_session(folder, order, after, models, study, local_decisions=()):
    common = evaluate(folder, DATA/study['reference'], save=False)
    require(common['validation_passed'] and common['all_reference_windows_scored'], str(common['errors']))
    consumer = load(folder/'consumer-summary.json')
    require(consumer['trial_order'] == order and consumer['baseline_after'] == after
            and consumer['comparison'] == study['id'], 'Wrong study or order')
    collector = common['collector']
    raw = read_rows(folder/'decoded.jsonl')
    windows = read_rows(folder/'ai-windows.jsonl')
    receipts = read_rows(folder/'prediction-receipts.jsonl')
    by_id = {w['window_id']: w for w in windows}
    ordered = [by_id[r['prediction_id']] for r in receipts]
    scores = score(models, study, ordered)
    for item, ack, expected in zip(ordered, receipts, scores):
        prediction = ack['prediction']
        require(prediction['comparison'] == expected and prediction.get('trial') == fixture_identity(item),
                'Model or fixture attribution changed')
    load_test = [load(folder/(mode+'.json')) for mode in ('baseline','monitored')]
    supervisor = load_test[1]['pid']
    require(all(t['files'] == 128 and t['bytes'] == 65536 and len(t['passes_ms']) == 4
                and min(t['passes_ms']) > 0 for t in load_test), 'Invalid timed workload')
    markers = read_rows(folder/'marker.jsonl')
    require(len(markers) == 1 and markers[0]['pid'] == supervisor and markers[0]['action'] == 'set'
            and markers[0]['marker'] == 'TraceGuardLab_' + folder.name, 'Registry marker mismatch')
    children = [load(folder/(m+'.json')) for m in order]
    expected_hashes = [dict(mode=c['mode'], **e) for c in sorted(children, key=lambda a:'OFSQE'.index(a['mode']))
                       for e in c['hashes']]
    require(load(folder/'rehash.json') == expected_hashes, 'Independent file verification failed')
    common['source_sha256']['rehash.json'] = digest(folder/'rehash.json')
    require(''.join(c['mode'] for c in children) == order and len({c['root'] for c in children}) == 3
            and collector['ready_qpc'] < markers[0]['qpc'] < children[0]['launched']
            and children[-1]['exited'] <= collector['end_qpc']
            and all(a['exited'] < b['launched'] for a,b in zip(children, children[1:])), 'Unexpected order')
    modes = {c['mode']:audit_child(c, raw, windows, receipts, supervisor, collector['qpc_frequency'],local_decisions)
             for c in children}
    export = load(folder/'batch_export/metadata.json')
    proof = load(folder/'batch_export/verification.json')
    require(len(proof) == 32 and all(e['sha256'] == export['expected_sha256'] and not e['original_exists']
                                     for e in proof), 'Benign export failed')
    controls = {}
    for key, pid in [('load', supervisor), ('export', export['pid'])]:
        checks = [r['prediction'] for r, w in zip(receipts, ordered) if w['pid'] == pid]
        require(checks and all('trial' not in p for p in checks), 'Benign workload not independently scored')
        controls[key] = {m:any(p['comparison'][m] >= 0.5 for p in checks) for m in ('forest','suffix')}
    resources = load(folder/'collector-resources.json')
    baseline, monitored = [round(mean(t['passes_ms']), 5) for t in load_test]
    return dict(group=folder.name, order=order, modes=modes, false_alarms=controls, events_lost=collector['events_lost'],
                baseline_ms=baseline, monitored_ms=monitored, baseline_after=after,
                collector_cpu_ms=resources['cpu_ms'], collector_peak_bytes=resources['peak_bytes'],
                host_cpu_ms=consumer['host_cpu_ms'], host_peak_bytes=consumer['host_process_peak_bytes'],
                scored_windows=len(scores), source_sha256=common['source_sha256'])


def report(output, verify):
    plan, state, done = settings(output)
    require(len(done) == len(plan['order']) == len({a['group'] for a in done}), 'Missing or repeated trial')
    models, study = frozen(ROOT, DATA/plan['training'])
    require(study['threshold'] == plan['threshold'] == .5, 'Unexpected threshold')
    sessions = [audit_session(DATA/a['group'], a['order'], after, models, study)
                for a,after in zip(done,plan['baseline_after'])]
    saved = {k:[s['modes'][k]['saved'] for s in sessions] for k in 'OFS'}
    summary = dict(saved=saved, paired_delta=[a-b for a,b in zip(saved['F'],saved['S'])],
                   median_saved={k:median(v) for k,v in saved.items()},
                   overhead_percent=round(100*(mean(s['monitored_ms'] for s in sessions)/
                                               mean(s['baseline_ms'] for s in sessions)-1), 3))
    result = dict(plan=plan, attempts=state['attempts'], sessions=sessions, summary=summary)
    if verify:
        require(result == load(output/'report.json'), 'Supervised results changed')
    else:
        atomic_json(output/'report.json', result)
    print(summary)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture', 'one', 'report', 'verify'])
    parser.add_argument('--quality', action='store_true', help='Compare the forest with verified exports')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.output is None:
        args.output = DATA/('quality-v1' if args.quality else 'supervised-v1')
    if args.action in ('capture', 'one'):
        capture(args.output.resolve(), args.action == 'one', args.quality)
    elif args.quality:
        from .quality_report import report as quality_report
        quality_report(args.output, args.action == 'verify')
    else:
        report(args.output, args.action == 'verify')


if __name__ == '__main__':
    main()
