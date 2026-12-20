"""Validate a bounded realtime write-monitor trial and measure guest-QPC latency."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import median

from .model import windows_path


SCENARIOS = {'repeat3': (3, 4), 'paced32': (32, 1), 'fast128': (128, 1)}


def paired_evidence(records, volume_map):
    """Replay raw callback order, retaining collisions and unrelated IRP begins."""
    pending, evidence = {}, set()
    for row in records:
        name = row['event_name']
        pointer = row.get('payload', {}).get('IrpPtr')
        if not name.startswith('FileIO/') or not pointer:
            continue
        if name != 'FileIO/OperationEnd':
            pending[pointer] = (row, pointer in pending)
            continue
        beginning, ambiguous = pending.pop(pointer, (None, False))
        status = row['payload']['NtStatus']
        if (beginning is None or ambiguous or beginning['event_name'] != 'FileIO/Write'
                or status < 0 or status >= 0x80000000 or status == 0x103):
            continue
        path = beginning['payload'].get('FileName', '')
        for native, drive in sorted(volume_map.items(), key=lambda pair: -len(pair[0])):
            if path.lower().startswith(native.lower() + '\\'):
                path = drive + path[len(native):]
                break
        try:
            path = windows_path(path)
        except ValueError:
            continue
        evidence.add((beginning['pid'], beginning['qpc'], beginning['received_qpc'],
                      path, row['qpc'], row['received_qpc'], status))
    return evidence


def distribution(values):
    values = sorted(values)
    if not values:
        return None
    # Explicit linear interpolation; meaningful only as a description of this trial.
    position = (len(values) - 1) * .95
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    return dict(count=len(values), min=min(values), median=median(values),
                p95=values[lower] + (values[upper] - values[lower]) * (position - lower), max=max(values))


def validate_scenario(ready, records, writes, notices, metadata, actions, verification):
    errors = []
    scenario = metadata['scenario']
    if scenario not in SCENARIOS or metadata.get('label') != 'controlled_live_probe':
        raise ValueError('Unsupported live fixture')
    count, repetitions = SCENARIOS[scenario]
    frequency = ready['qpc_frequency']
    if frequency <= 0 or metadata['qpc_frequency'] != frequency:
        raise ValueError('QPC frequency mismatch')
    ms = lambda ticks: ticks * 1000 / frequency
    pid = metadata['pid']
    start, end = metadata['phase_start_qpc'], metadata['phase_end_qpc']
    root = windows_path(metadata['test_directory'])
    if not root.startswith(windows_path(ready['protected_root']) + '\\'):
        errors.append('Probe outside monitored tree')
    if not ready['ready_qpc'] < start <= end:
        errors.append('Phase started before monitor was ready')
    starts = [r for r in records if r['event_name'] == 'Process/Start' and r['pid'] == pid and r['qpc'] < start]
    if len(starts) != 1:
        return dict(scenario=scenario, errors=errors + ['Missing or ambiguous process lifetime'])
    lifetime = starts[0]['qpc']
    if any(r['pid'] == pid and r['event_name'] in {'Process/Start', 'Process/Stop'}
           and start <= r['qpc'] <= end for r in records):
        errors.append('Process lifecycle changed inside phase')
    if (metadata['count'], metadata['repetitions']) != (count, repetitions) or len(actions) != count * repetitions:
        errors.append('Unexpected action count')
    paths = {windows_path(a['path']) for a in actions}
    if len(paths) != count or any(not p.startswith(root + '\\') for p in paths):
        errors.append('Unexpected fixture paths')
    if (len(verification) != count or {windows_path(v['path']) for v in verification} != paths
            or any(v['sha256'] != metadata['expected_sha256'] for v in verification)):
        errors.append('Final file hashes/count do not match')
    chosen = [w for w in writes if w['pid'] == pid and w['process_start_qpc'] == lifetime
              and windows_path(w['path']).startswith(root + '\\') and start <= w['event_qpc'] <= end]
    coverage = []
    for a in actions:
        if not start <= a['qpc_before'] <= a['qpc_after'] <= end:
            errors.append('Action outside labeled phase')
        matched = [w for w in chosen if windows_path(w['path']) == windows_path(a['path'])
                   and a['qpc_before'] <= w['event_qpc'] <= a['qpc_after']]
        coverage.append(bool(matched))
    if not all(coverage):
        errors.append('Missing confirmed ETW writes for fixture actions')
    evidence = paired_evidence(records, ready.get('volume_map', {}))
    for w in chosen:
        if (not 0 <= w['status'] < 0x80000000 or w['status'] == 0x103
                or not w['event_qpc'] <= w['completion_qpc'] <= w['completion_received_qpc']
                or not w['event_qpc'] <= w['write_received_qpc'] <= w['completion_received_qpc']):
            errors.append('Unsuccessful write or invalid timing')
        if (w['pid'], w['event_qpc'], w['write_received_qpc'], windows_path(w['path']),
                w['completion_qpc'], w['completion_received_qpc'], w['status']) not in evidence:
            errors.append('Confirmed write lacks unambiguous paired raw evidence')
        if not any(windows_path(a['path']) == windows_path(w['path'])
                   and a['qpc_before'] <= w['event_qpc'] <= a['qpc_after'] for a in actions):
            errors.append('Write does not match an action')
    alerts = [n for n in notices if n['kind'] == 'confirmed_write_burst'
              and n['pid'] == pid and n['process_start_qpc'] == lifetime]
    if len(alerts) != (0 if scenario == 'repeat3' else 1):
        errors.append('Unexpected number of threshold crossings')
    results = []
    for alert in alerts:
        published = [n['published_qpc'] for n in notices
                     if n['kind'] == 'notification_published' and n['alert_id'] == alert['alert_id']]
        if len(published) != 1:
            errors.append('Notification publication evidence missing or duplicated')
            continue
        publication = published[0]
        triggers = [w for w in chosen if w['event_qpc'] == alert['trigger_event_qpc']
                    and w['completion_qpc'] == alert['completion_qpc']
                    and w['completion_received_qpc'] == alert['completion_received_qpc']
                    and windows_path(w['path']) == windows_path(alert['path'])]
        available = [w for w in chosen if w['completion_received_qpc'] <= alert['decision_qpc']
                     and alert['watermark_qpc'] - 10 * frequency <= w['event_qpc'] <= alert['watermark_qpc']]
        available_paths = {windows_path(w['path']) for w in available}
        if (len(triggers) != 1 or alert['threshold'] != 4 or alert['window_seconds'] != 10
                or len(available_paths) < 4 or alert['distinct_paths'] != len(available_paths)
                or alert['detector'] != 'rule_not_ml' or alert['response'] != 'notification_only'):
            errors.append('Alert is not justified by available writes')
        if not alert['completion_received_qpc'] <= alert['decision_qpc'] <= publication:
            errors.append('Invalid alert publication timing')
        completed = {windows_path(a['path']) for a in actions if a['qpc_after'] <= publication}
        results.append(dict(
            first_action_to_publication_ms=ms(publication - min(a['qpc_before'] for a in actions)),
            trigger_request_to_publication_ms=ms(publication - alert['trigger_event_qpc']),
            completion_delivery_ms=ms(alert['completion_received_qpc'] - alert['completion_qpc']),
            callback_to_decision_ms=ms(alert['decision_qpc'] - alert['completion_received_qpc']),
            decision_to_publication_ms=ms(publication - alert['decision_qpc']),
            published_before_phase_end=publication < end,
            fixture_files_written_before_publication=len(completed)))
    return dict(scenario=scenario, files=count, actions=len(actions), confirmed_writes=len(chosen),
                covered_actions=sum(coverage), phase_duration_ms=ms(end - start), alerts=results,
                write_delivery_ms=distribution([ms(w['write_received_qpc'] - w['event_qpc']) for w in chosen]),
                completion_delivery_ms=distribution([ms(w['completion_received_qpc'] - w['completion_qpc']) for w in chosen]),
                errors=sorted(set(errors)))


def evaluate(directory):
    load = lambda name: json.loads((directory / name).read_text(encoding='utf-8-sig'))
    lines = lambda name: [json.loads(line) for line in (directory / name).read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    ready, summary = load('live-ready.json'), load('live-summary.json')
    raw, writes, notices = lines('live-raw.jsonl'), lines('live-writes.jsonl'), lines('live-alerts.jsonl')
    errors = []
    if summary.get('failure') is not None or summary.get('events_lost') != 0 or summary.get('session_still_active') is not False:
        errors.append('Collector failed, lost events or left its session active')
    if summary['qpc_frequency'] != ready['qpc_frequency'] or ready['session_name'] != summary['session_name']:
        errors.append('Session/clock identity mismatch')
    if summary['confirmed_writes'] != len(writes) or summary['alerts'] != sum(n['kind'] == 'confirmed_write_burst' for n in notices):
        errors.append('Output counters do not match journals')
    if (ready.get('source') != 'realtime_etw' or ready.get('detector') != 'rule_not_ml'
            or ready.get('threshold') != 4 or ready.get('window_seconds') != 10):
        errors.append('Unexpected live detector configuration')
    scenarios = []
    for scenario in SCENARIOS:
        meta = load(scenario + '/live-probe-metadata.json')
        if meta['phase_end_qpc'] > summary['end_qpc']:
            errors.append('Collector ended before probe phase')
        scenarios.append(validate_scenario(ready, raw, writes, notices, meta,
                                          lines(scenario + '/actions.jsonl'), load(scenario + '/verification.json')))
    report = dict(schema_version=1, group_id=directory.name, detector='confirmed_write_burst_rule_not_ml',
                  label='controlled_live_probe', collector=summary, scenarios=scenarios, errors=errors,
                  validation_passed=not errors and all(not r['errors'] for r in scenarios),
                  limits=['Notifications only: no process termination, network isolation or prevention.',
                          'Only successful FileIO/Write operations and processes started during this session.',
                          'Publication means JSONL flushed in the guest, not a visible user-interface notification.',
                          'Timings describe this bounded instrumented trial, not an attack detection benchmark.',
                          'Full raw journaling and per-write flushing contribute to measured latency.',
                          'Frozen ML model remains offline; this is a separate live write-only rule.'])
    report['source_sha256'] = {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in directory.rglob('*') if p.is_file() and p.name != 'live-report.json'}
    (directory / 'live-report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    report = evaluate(parser.parse_args().directory)
    print(json.dumps(dict(validation_passed=report['validation_passed'], errors=report['errors'],
                          scenarios=report['scenarios']), indent=2))
    return 0 if report['validation_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
