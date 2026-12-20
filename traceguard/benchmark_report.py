"""Validate a small paired collector-overhead experiment (no ML consumer)."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import median
from .etl import convert
from .simulation import validate_scenario

MODES = ['baseline', 'monitored', 'monitored', 'baseline', 'baseline', 'monitored']


def operation_ms(actions, begin, end, frequency):
    if frequency <= 0 or not actions:
        raise ValueError('Missing actions or invalid clock')
    if any(not begin <= a['qpc_before'] <= a['qpc_after'] <= end for a in actions):
        raise ValueError('Action timing outside phase')
    if any(a['qpc_after'] > b['qpc_before'] for a, b in zip(actions, actions[1:])):
        raise ValueError('Sequential fixture actions overlap')
    return sum(a['qpc_after'] - a['qpc_before'] for a in actions) * 1000 / frequency


def evaluate(directory, *, save=True):
    load = lambda path: json.loads(path.read_text(encoding='utf-8-sig'))
    source = load(directory / 'benchmark-results.json')
    errors, trials = [], []
    if [r['mode'] for r in source['trials']] != MODES:
        raise ValueError('Incomplete or altered trial sequence')
    generator_hashes, collector_hashes = set(), set()
    for row in source['trials']:
        folder = directory / row['trial']
        meta = load(folder / 'fixture/simulation-metadata.json')
        verification = load(folder / 'fixture/verification.json')
        actions = [json.loads(line) for line in (folder / 'fixture/actions.jsonl').read_text().splitlines()]
        generator_hashes.add(meta['generator_sha256'])
        if (meta['count'] != 32 or meta['content_bytes'] != 1048576 or meta['delay_ms'] != 200
                or len(actions) != 64 or len(verification) != 32
                or meta['qpc_frequency'] != source['qpc_frequency']):
            errors.append(row['trial'] + ': fixture parameters differ')
        expected_hash = hashlib.sha256(b'B' * 1048576).hexdigest()
        if (meta['expected_sha256'] != expected_hash
                or any(v['original_exists'] or v['sha256'] != expected_hash for v in verification)):
            errors.append(row['trial'] + ': fixture contents differ')
        for action in actions:
            if not meta['phase_start_qpc'] <= action['qpc_before'] <= action['qpc_after'] <= meta['phase_end_qpc']:
                errors.append(row['trial'] + ': action timing outside phase')
        observation = None
        if row['mode'] == 'monitored':
            ready = load(folder / 'transport/ready.json')
            collector_hashes.add(ready['collector_sha256'])
            observation = load(folder / 'collector/collector-summary.json')
            if observation['failure'] is not None or observation['events_lost'] or observation['session_still_active']:
                errors.append(row['trial'] + ': collector unhealthy')
            records = [json.loads(line) for line in (folder / 'collector/decoded.jsonl').read_text().splitlines()]
            normalized, _ = convert(records)
            _, coverage_errors = validate_scenario(records, normalized, meta, actions, verification)
            errors.extend(row['trial'] + ': ' + error for error in coverage_errors)
        for name in ('workload', 'collector'):
            item = row[name]
            if item is not None and (item['exit_code'] != 0 or item['cpu_ms'] < 0
                                     or item['memory_samples'] <= 0 or item['sampled_peak_working_set_bytes'] <= 0):
                errors.append(row['trial'] + ': invalid resource observation')
        frequency = source['qpc_frequency']
        trials.append(dict(trial=row['trial'], mode=row['mode'], pair=row['pair'],
                           application_operation_ms=operation_ms(actions, meta['phase_start_qpc'], meta['phase_end_qpc'], frequency),
                           phase_ms=(meta['phase_end_qpc'] - meta['phase_start_qpc']) * 1000 / frequency,
                           workload_wall_ms=row['workload_wall_ms'], workload_cpu_ms=row['workload']['cpu_ms'],
                           workload_sampled_peak_mib=row['workload']['sampled_peak_working_set_bytes'] / 1048576,
                           collector_cpu_during_workload_ms=row['collector_cpu_during_workload_ms'],
                           collector_total_cpu_ms=row['collector']['cpu_ms'] if row['collector'] else None,
                           collector_sampled_peak_mib=row['collector']['sampled_peak_working_set_bytes'] / 1048576 if row['collector'] else None,
                           exported_events=observation['exported_events'] if observation else None))
    if len(generator_hashes) != 1:
        errors.append('Workload binary changed between trials')
    if len(collector_hashes) != 1:
        errors.append('Collector binary changed between trials')
    pairs = []
    for number in (1, 2, 3):
        pair = {t['mode']: t for t in trials if t['pair'] == number}
        a, b = pair['baseline'], pair['monitored']
        pairs.append(dict(pair=number,
                          operation_delta_ms=b['application_operation_ms'] - a['application_operation_ms'],
                          operation_delta_percent=(b['application_operation_ms'] / a['application_operation_ms'] - 1) * 100,
                          wall_delta_ms=b['workload_wall_ms'] - a['workload_wall_ms']))
    monitored = [t for t in trials if t['mode'] == 'monitored']
    report = dict(validation_passed=not errors, errors=errors, trials=trials, pairs=pairs,
                  logical_processors=source['logical_processors'], generator_sha256=sorted(generator_hashes),
                  collector_sha256=sorted(collector_hashes),
                  median_operation_delta_percent=median(p['operation_delta_percent'] for p in pairs),
                  collector_cpu_during_workload_ms=[t['collector_cpu_during_workload_ms'] for t in monitored],
                  collector_sampled_peak_mib=[t['collector_sampled_peak_mib'] for t in monitored],
                  limits=['Three sequential pairs, order AB/BA/AB; not a statistically reliable general overhead estimate.',
                          'No Mac ML consumer: model cost and host processing are excluded.',
                          'Application operation time sums measured API calls; excludes intentional sleeps and does not measure physical disk persistence.',
                          'Working set sampled with requested 20-ms waits plus scheduling/measurement time; short peaks can be missed. Other processes and host/VM memory are excluded.',
                          'Collector total CPU covers its entire 15-second session; during-workload CPU covers the child lifetime.',
                          'OS background activity and filesystem caches were not controlled.'])
    if save:
        (directory / 'benchmark-report.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    report = evaluate(parser.parse_args().directory)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['validation_passed'] else 1)
