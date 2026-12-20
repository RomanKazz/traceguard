"""Evaluate controlled benign workloads; export labels without claiming detection accuracy."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from .etl import convert
from .engine import RuleEngine
from .model import FileEvent, windows_path
from .policy import Policy


def completed_operations(records):
    pending = {}
    for e in sorted(records, key=lambda e:e['qpc']):
        name, payload = e['event_name'], e.get('payload', {})
        irp = payload.get('IrpPtr')
        if not irp or not name.startswith('FileIO/'): continue
        if name == 'FileIO/OperationEnd':
            begin = pending.pop(irp, None)
            if begin is not None: yield begin, e
        elif name != 'FileIO/RenamePath':
            # A collision invalidates attribution until this slot completes.
            pending[irp] = e if irp not in pending else None


def read_rows(path):
    with path.open(encoding='utf-8-sig') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def evaluate(root):
    records = read_rows(root/'decoded.jsonl')
    normalized, normalization = convert(records)
    completed = list(completed_operations(records))
    qpc = {(e['pid'],e['timestamp_utc'],e['event_name']):e['qpc'] for e in records}
    reports, dataset, failures = [], [], []
    for scenario in ('edit','backup','rename_edit','failures'):
        metadata = json.loads((root/scenario/'metadata.json').read_text())
        pid = metadata['pid']; folder = windows_path(metadata['test_directory'])
        events = [e for e in normalized if e['pid']==pid and e['path'].startswith(folder+'\\')]
        policy = Policy.from_dict(dict(protected_roots=[folder],allowed_image_sha256=[],burst_file_count=4,burst_window_seconds=10))
        engine = RuleEngine(policy)
        alerts = [a.to_dict() for e in events for a in engine.process(FileEvent.from_dict(e))]
        action_reports = []
        for action in read_rows(root/scenario/'actions.jsonl'):
            before, after = action['qpc_before'], action['qpc_after']
            expected_action = 'create' if action['action']=='copy' else action['action']
            expected_path = windows_path(action['target_path'] if action['action']=='copy' else action['path'])
            matches = [e for e in events if e['action']==expected_action and e['path']==expected_path
                       and before <= qpc.get((pid,e['timestamp_utc'],'FileIO/'+expected_action.capitalize()),-1) <= after]
            negatives = []
            for begin,end in completed:
                if (begin['pid']==pid and before <= begin['qpc'] <= end['qpc'] <= after
                    and int(end['payload'].get('NtStatus',0)) & 0x80000000):
                    path = begin['payload'].get('FileName')
                    if path and windows_path(path) in {windows_path(action['path']), expected_path}:
                        negatives.append(dict(event_name=begin['event_name'],ntstatus=hex(int(end['payload']['NtStatus']) & 0xffffffff)))
            if action['success']:
                ok = bool(matches) and all(e['success'] is True for e in matches)
                if action['action']=='rename':
                    ok = ok and all(e['target_path']==windows_path(action['target_path']) for e in matches)
            else:
                ok = bool(negatives) and not any(e['success'] is True for e in matches)
            ok = ok and action['success']==action['expected_success']
            if not ok: failures.append(scenario+': '+action['action']+' '+action['path'])
            action_reports.append(dict(action=action,coverage='destination_creation_only' if action['action']=='copy' else 'operation_or_failed_open',normalized_matches=len(matches),negative_completions=negatives,verified=ok))
        for e in events:
            dataset.append(dict(label='benign',scenario=scenario,group_id=root.name,process_instance=FileEvent.from_dict(e).process_instance,event=e))
        reports.append(dict(scenario=scenario,pid=pid,normalized_events=len(events),
                            alert_counts=dict(Counter(a['rule'] for a in alerts)),alerts=alerts,actions=action_reports))
    copies = json.loads((root/'copy-verification.json').read_text(encoding='utf-8-sig'))
    copy_meta = json.loads((root/'backup'/'metadata.json').read_text())
    if len(copies) != copy_meta.get('copy_count', 12) or any(not c['equal'] or c['source_sha256'] != c['target_sha256'] for c in copies):
        failures.append('Copy file contents did not match')
    raw_summary = (root/'decoder-summary.json').read_bytes()
    decoder = json.loads(raw_summary.decode('utf-16' if raw_summary.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'))
    if decoder.get('events_lost') != 0:
        failures.append('ETW reports lost events or loss information is missing')
    copy_actions = [a for a in read_rows(root/'backup'/'actions.jsonl') if a['action']=='copy']
    expected_pairs = {(windows_path(a['path']), windows_path(a['target_path'])) for a in copy_actions}
    actual_pairs = {(windows_path(c['source']), windows_path(c['target'])) for c in copies}
    if actual_pairs != expected_pairs or len(actual_pairs) != len(copies):
        failures.append('Copy verification does not cover the expected unique file pairs')
    report = dict(decoder=decoder,variant=copy_meta.get('variant', 0), generator_sha256=copy_meta.get('generator_sha256'), copies_verified=len(copies), group_id=root.name,label='benign',scenarios=reports,failures=failures,normalization=normalization,
                  limitations=['One controlled run with one executable; not representative benign coverage.',
                               'Unknown image hashes deliberately trigger policy violations.',
                               'Mass-change alerts on benign activity are candidates for false-alarm analysis, not an estimated false-positive rate.',
                               'Failed opens may prevent Write/Delete/Rename events; negative completions remain in raw telemetry.',
                               'Copy validation checks destination creation, not complete observation of copied bytes.'])
    (root/'benign-report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (root/'labeled-events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in dataset),encoding='utf-8')
    digest = hashlib.sha256((root/'labeled-events.jsonl').read_bytes()).hexdigest()
    (root/'dataset-manifest.json').write_text(json.dumps(dict(schema_version=1,group_id=root.name,label='benign',
        variant=copy_meta.get('variant', 0),generator_sha256=copy_meta.get('generator_sha256'),
        events=len(dataset),sha256=digest,validation_passed=not failures,split='unassigned',source='controlled_windows_etw',
        rule='Keep this whole recording in one split; do not randomly split its events.'),indent=2),encoding='utf-8')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    report=evaluate(parser.parse_args().directory)
    print(json.dumps(dict(failures=report['failures'],scenarios=[{k:s[k] for k in ('scenario','pid','normalized_events','alert_counts')} for s in report['scenarios']]),indent=2))
    return int(bool(report['failures']))

if __name__=='__main__': raise SystemExit(main())
