"""Prospective comparison of rapid notices and high-priority warnings on fresh sessions."""
import argparse
from pathlib import Path

from .collection_v2 import digest
from .cooperative_report import check
from .live_ai import atomic_json, run
from .live_ai_report import evaluate
from .native_suite import load
from .rapid_capture import protocol
from .rapid_report import mixed_rows, metrics


def collect(project, out):
    root = project / 'recordings'
    config = protocol(project)['plan']
    source = project / 'experiments/priority.json'
    plan = load(source)
    if not out.exists():
        out.mkdir()
        atomic_json(out / 'captures.json', dict(plan_hash=digest(source), attempts=[]))
    state = load(out / 'captures.json')
    check(state['plan_hash'] == digest(source), 'Changed priority protocol')
    index = sum(not t['failure'] for t in state['attempts'])
    check(index < len(plan['control_delay_ms']), 'All priority trials already recorded')
    for delay in plan['control_delay_ms'][index:]:
        directory, summary = run(project, root / config['model'], sustained=True,
                                 prioritize=True, slow_control=bool(delay), **config['settings'])
        state['attempts'].append(dict(group=directory.name, delay_ms=delay, failure=summary['failure']))
        atomic_json(out / 'captures.json', state)
        check(not summary['failure'], str(summary['failure']))


def summarize(project, out, *, save=False):
    root = project / 'recordings'
    config = protocol(project)['plan']
    source = project / 'experiments/priority.json'
    plan = load(source)
    state = load(out / 'captures.json')
    check(state['plan_hash'] == digest(source), 'Changed priority protocol')
    development = load(root / plan['development_data'] / 'captures.json')
    seen = {t['group'] for t in development['captures'] + development.get('excluded', [])}
    seen.update(t['group'] for t in load(root / plan['development_data'] / 'pairs/plan.json')['trials'])
    rows, delays, excluded = [], [], []
    for trial in state['attempts']:
        group = trial['group']
        check(group not in seen, 'Reused session')
        seen.add(group)
        folder = root / group
        consumer = load(folder / 'consumer-summary.json')
        if trial['failure']:
            check(consumer['predictions_revoked'] and consumer['failure'] == trial['failure'], 'Invalid exclusion')
            excluded.append(trial)
            continue
        check(consumer['streaming_settings'] == dict(config['settings'], prioritize=True), 'Unexpected settings')
        delay = load(folder / 'batch_convert/metadata.json')['delay_ms']
        check(delay == trial['delay_ms'], 'Wrong conversion pace')
        delays.append(delay)
        report = evaluate(folder, root / config['model'], save=save)
        check(report['validation_passed'] and report['all_reference_windows_scored'], str(report['errors']))
        if not save:
            check(report == load(folder / 'live-ai-report.json'), 'Changed live audit')
        for row in mixed_rows(folder, report, config):
            if row['scenario'] == 'batch_convert':
                row['delay_ms'] = delay
                check(row['duration_ms'] >= 31 * delay, 'Conversion finished before programmed pauses')
            rows.append(row)
    check(delays == plan['control_delay_ms'], 'Incomplete trials')
    totals = metrics(rows)
    totals['detected']['urgent'] = sum(r['urgent'] for r in rows if r['simulation'])
    totals['false_alarms']['urgent'] = sum(r['urgent'] for r in rows if not r['simulation'])
    totals['urgent_timely_paced'] = sum(r['urgent_timely'] for r in rows if r['scenario'] == 'simulation-paced')
    targets = plan['targets']
    criteria = dict(timely=totals['urgent_timely_paced'] >= targets['timely_paced_min'],
                    false_alarms=totals['false_alarms']['urgent'] <= targets['false_positives_max'],
                    sensitivity=totals['detected']['urgent'] > totals['detected']['v2'])
    result = dict(plan_hash=state['plan_hash'], rows=rows, totals=totals, excluded=excluded, criteria=criteria)
    if save:
        atomic_json(out / 'report.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', action='store_true')
    args = parser.parse_args()
    out = Path('recordings/priority-v1')
    if args.capture:
        collect(Path.cwd(), out)
    result = summarize(Path.cwd(), out, save=True)
    print(result['totals'], result['criteria'])
