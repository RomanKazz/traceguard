"""Reproduce the rapid experiment from guest acknowledgements and verified file journals."""
import argparse
from pathlib import Path
from statistics import median

from .cooperative_report import check, summarize as summarize_pairs
from .live_ai import atomic_json
from .live_ai_report import evaluate
from .native_suite import load
from .rapid_capture import protocol
from .sequences import read_rows


def mixed_rows(folder, report, plan):
    check([s['scenario'] for s in report['scenarios']] == plan['workloads'], 'Workload list changed')
    frequency = report['collector']['qpc_frequency']
    starts = [e for e in read_rows(folder/'decoded.jsonl') if e['event_name'] == 'Process/Start']
    warnings = {r['warning']['process_start_qpc']: r for r in report['rapid_receipts']}
    check(len(warnings) == len(report['rapid_receipts']), 'Repeated process warning')
    for row in report['scenarios']:
        name = row['scenario']
        simulated = name.startswith('simulation-')
        metadata = load(folder / name / ('simulation-metadata.json' if simulated else 'metadata.json'))
        actions = read_rows(folder / name / 'actions.jsonl')
        begin = min(a['qpc_before'] for a in actions)
        end = max(a['qpc_after'] for a in actions)
        matches = [e for e in starts if e['pid'] == metadata['pid'] and e['qpc'] < begin]
        check(len(matches) == 1, 'Ambiguous process lifetime')
        ack = warnings.pop(matches[0]['qpc'], None)
        if ack:
            check(ack['warning']['pid'] == metadata['pid'], 'Warning belongs to a different process')
            check(all(begin <= e['write_qpc'] <= e['end_qpc'] <= end
                      for e in ack['warning']['evidence']), 'Warning derived from setup or verification')
        ai = min((p['receipt_qpc'] for p in row['predictions'] if p['is_anomaly']), default=None)
        rule = ack['receipt_qpc'] if ack else None
        first = min((q for q in (ai, rule) if q is not None), default=None)
        check(first is None or first >= begin, 'Warning predates the workload')
        def ms(qpc):
            return (qpc - begin) * 1000 / frequency if qpc is not None else None
        result = dict(group=folder.name, scenario=name, simulation=simulated, duration_ms=ms(end),
                   v2=ai is not None, rule=rule is not None, combined=first is not None,
                   v2_ms=ms(ai), rule_ms=ms(rule), first_ms=ms(first),
                   timely=first is not None and first < end,
                   actions_complete=sum(a['qpc_after'] <= first for a in actions) if first is not None else None)
        if report['streaming_settings'].get('prioritize'):
            urgent = rule if ack and ack['warning']['priority'] == 'urgent' else None
            trigger = min((q for q in (ai, urgent) if q is not None), default=None)
            result.update(urgent=trigger is not None, urgent_ms=ms(trigger),
                          urgent_timely=trigger is not None and trigger < end)
        yield result
    check(not warnings, 'Unassigned warning outside the measured workloads')


def native_rows(folder, report, plan, kind):
    metadata = load(folder / 'native-metadata.json')
    profile = plan['native_profile']
    check((metadata['file_count'], metadata['file_bytes'], metadata['fixture_seed']) ==
          (profile['file_count'], profile['file_bytes'], profile['seed']), 'Native profile changed')
    check((metadata.get('suite') == 'additional_utilities') == (kind == 'utilities'), 'Wrong utility suite')
    pids = {r['scenario']: r['pid'] for r in metadata['runs']}
    warnings = {r['warning']['pid'] for r in report['rapid_receipts']}
    check(len(set(pids.values())) == len(pids) and warnings <= set(pids.values()), 'Ambiguous utility identity')
    for row in report['scenarios']:
        name, ai = row['scenario'], row['model_false_positive']
        rule = pids[name] in warnings
        yield dict(group=folder.name, scenario=name, simulation=False, v2=ai, rule=rule, combined=ai or rule)


def metrics(rows):
    simulations = [x for x in rows if x['simulation']]
    benign = [x for x in rows if not x['simulation']]
    paced = [x for x in simulations if x['scenario'] == 'simulation-paced']
    delays = [x['first_ms'] for x in paced if x['combined']]
    return dict(simulations=len(simulations), benign=len(benign), timely=sum(x['timely'] for x in simulations),
                timely_paced=sum(x['timely'] for x in paced),
                paced_median_ms=median(delays) if delays else None,
                detected={k:sum(x[k] for x in simulations) for k in ('v2','rule','combined')},
                false_alarms={k:sum(x[k] for x in benign) for k in ('v2','rule','combined')})


def summarize(project, out, *, save=False):
    root = project / 'recordings'
    state = load(out / 'captures.json')
    check(all(state[k] == v for k,v in protocol(project).items()), 'Rapid protocol or detector changed')
    plan = state['plan']
    for trial in state.get('excluded', []):
        failed = load(root / trial['group'] / 'consumer-summary.json')
        check(failed['predictions_revoked'] and failed['failure'] and failed['failure'] == trial['failure'],
              'Excluded trial without a recorded failure')
    pair_plan = load(out / 'pairs/plan.json')
    check([c['kind'] for c in state['captures']] + [t['order'] for t in pair_plan['trials']] == plan['trials'],
          'Incomplete or reordered trial plan')
    captures = state['captures'] + pair_plan['trials']
    check(len({c['group'] for c in captures}) == len(captures), 'Duplicate capture')
    rows = []
    for trial in captures:
        folder = root / trial['group']
        consumer = load(folder / 'consumer-summary.json')
        check(not trial['failure'] and consumer['streaming_settings'] == plan['settings']
              and consumer['model_sha256'] == plan['model_sha256'], 'Failed trial or settings mismatch')
        if 'order' in trial:
            continue
        report = evaluate(folder, root / plan['model'], save=save)
        check(report['validation_passed'] and report['all_reference_windows_scored'], str(report['errors']))
        if not save:
            check(report == load(folder / 'live-ai-report.json'), 'Audit changed for ' + folder.name)
        if trial['kind'] == 'mixed':
            rows.extend(mixed_rows(folder, report, plan))
        else:
            rows.extend(native_rows(folder, report, plan, trial['kind']))
    pairs = summarize_pairs(project, out / 'pairs', save=save)
    responses = [next(s for s in pair['scenarios'] if s['scenario'] == 'respond') for pair in pairs]
    totals, targets = metrics(rows), plan['targets']
    check((totals['simulations'], totals['benign']) == (9, 19), 'Incomplete denominator')
    criteria = dict(timely=totals['timely_paced'] >= targets['timely_paced_min'],
                    false_alarms=totals['false_alarms']['combined'] <= targets['false_positives_max'],
                    preserved=all(s['intact'] >= targets['intact_min_per_pair'] for s in responses))
    result = dict(plan_sha256=state['plan_sha256'], excluded=state.get('excluded', []),
                  rows=rows, totals=totals, pairs=pairs, criteria=criteria,
                  meets_all_targets=all(criteria.values()))
    if save:
        atomic_json(out / 'report.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('recordings/rapid-v1'))
    args = parser.parse_args()
    result = summarize(Path.cwd(), args.output, save=True)
    print(result['totals'], result['criteria'])
