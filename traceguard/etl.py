"""Offline normalization of decoded ETW with explicit process lifetimes and IRP pairing."""
import argparse
from collections import Counter
import json
import ntpath
from pathlib import Path
from .model import FileEvent, windows_path, parse_utc


def convert(records, snapshot=None):
    records = sorted(records, key=lambda e: e['qpc'])
    snapshot_stats = Counter()
    if snapshot is not None:
        if snapshot.get('schema_version') != 1 or snapshot.get('source') != 'OpenProcess_same_handle':
            raise ValueError('Unsupported snapshot schema or source')
        if records:
            first_time = parse_utc(records[0]['timestamp_utc'])
            trace_first_qpc, trace_last_qpc = records[0]['qpc'], records[-1]['qpc']
            boundaries = [(e['pid'], e['qpc']) for e in records
                          if e['event_name'] in {'Process/Start', 'Process/Stop'}]
            duplicate_pids = [p['pid'] for p in snapshot['processes']]
            for row in snapshot['processes']:
                pid = row['pid']
                try:
                    valid = (isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                             and duplicate_pids.count(pid) == 1
                             and trace_first_qpc <= row['qpc_before'] <= row['qpc_after'] <= trace_last_qpc
                             and parse_utc(row['process_start_utc']) < first_time
                             and not any(p == pid and q <= row['qpc_after'] for p, q in boundaries))
                    path = windows_path(row['image_path'])
                    if not valid: raise ValueError('Snapshot identity is ambiguous or outside trace')
                except (ValueError, TypeError, KeyError):
                    snapshot_stats['snapshot_rows_rejected'] += 1
                    continue
                records.append(dict(pid=pid, qpc=row['qpc_after'], event_name='Snapshot/Observed',
                                    timestamp_utc=row['process_start_utc'], payload=dict(row, image_path=path)))
                snapshot_stats['snapshot_rows_accepted'] += 1
            records.sort(key=lambda e: (e['qpc'], e['event_name'] == 'Snapshot/Observed'))
    active, identities, owners = {}, [], {}
    for i, e in enumerate(records):
        pid, name = e['pid'], e['event_name']
        if name == 'Process/Start':
            p = dict(pid=pid, start=e['timestamp_utc'], start_qpc=e['qpc'],
                     key=e['payload'].get('UniqueProcessKey'),
                     basename=ntpath.basename(e['payload'].get('ImageFileName', '')).lower(),
                     paths=set())
            active[pid] = p
            identities.append(p)
        if name == 'Snapshot/Observed' and pid not in active:
            row = e['payload']
            active[pid] = dict(pid=pid, start=row['process_start_utc'], start_qpc=e['qpc'],
                               key=None, basename=ntpath.basename(row['image_path']),
                               paths={row['image_path']}, source='etw_with_process_snapshot')
        p = active.get(pid)
        if p is not None:
            owners[i] = p
            if name == 'Image/Load':
                path = e['payload'].get('FileName', '')
                if ntpath.basename(path).lower() == p['basename']:
                    try: p['paths'].add(windows_path(path))
                    except ValueError: pass
        if name == 'Process/Stop':
            active.pop(pid, None)
    pending, output = {}, []
    stats = snapshot_stats

    def finish(item, status=None, extra_info=None):
        if item is None or item.get('action') is None:
            return
        if item.get('ambiguous') or status == 0x103:
            status = None
        e, p = item['event'], item['process']
        if item['action'] == 'create':
            # A Create request can just open a file. Only FILE_CREATED proves creation.
            if (status != 0 or extra_info != 2 or
                e['payload'].get('CreateOptions', 0) & 1 or
                e['payload'].get('FileAttributes', 0) & 0x10):
                return
        if p is None or len(p['paths']) != 1:
            stats['unresolved_process_or_image'] += 1
            return
        payload = e['payload']
        try:
            path = windows_path(payload.get('FileName'))
            target = windows_path(item['target']) if item.get('target') else None
            if item['action'] == 'rename' and target is None:
                stats['rename_target_missing'] += 1
                return
            normalized = dict(timestamp_utc=e['timestamp_utc'], pid=e['pid'],
                              process_start_utc=p['start'], image_path=next(iter(p['paths'])),
                              image_sha256=None, action=item['action'], path=path,
                              target_path=target, source=p.get('source', 'etw_traceevent'),
                              success=None if status is None else (int(status) & 0x80000000) == 0)
            FileEvent.from_dict(normalized)
            output.append(normalized)
            stats['unknown_result' if status is None else 'completed_result'] += 1
        except (ValueError, TypeError):
            stats['invalid_path_or_event'] += 1

    for i, e in enumerate(records):
        name, payload = e['event_name'], e.get('payload', {})
        irp = payload.get('IrpPtr')
        if not irp or not name.startswith('FileIO/'):
            continue
        if name == 'FileIO/OperationEnd':
            finish(pending.pop(irp, None), payload.get('NtStatus'), payload.get('ExtraInfo'))
        elif name == 'FileIO/RenamePath':
            item = pending.get(irp)
            if (item and item['action'] == 'rename' and e['pid'] == item['event']['pid']
                and payload.get('FileObject') == item['event']['payload'].get('FileObject')):
                item['target'] = payload.get('FileName')
        else:
            # Every begin, including operations we do not export, consumes the IRP slot.
            # Reused pointers must never attach an old request to a later completion.
            previous = pending.pop(irp, None)
            finish(previous)
            action = {'FileIO/Create':'create', 'FileIO/Write':'write', 'FileIO/Delete':'delete', 'FileIO/Rename':'rename'}.get(name)
            pending[irp] = dict(event=e, process=owners.get(i), action=action, ambiguous=previous is not None)
    for item in pending.values(): finish(item)
    output.sort(key=lambda e:e['timestamp_utc'])
    stats['process_starts'] = len(identities)
    stats['normalized_events'] = len(output)
    return output, dict(stats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('decoded', type=Path)
    parser.add_argument('--snapshot', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    with args.decoded.open(encoding='utf-8-sig') as stream:
        events, stats = convert([json.loads(line) for line in stream if line.strip()],
                                json.loads(args.snapshot.read_text(encoding='utf-8-sig')) if args.snapshot else None)
    args.output.write_text(''.join(json.dumps(e)+'\n' for e in events), encoding='utf-8')
    args.output.with_suffix('.report.json').write_text(json.dumps(stats,indent=2),encoding='utf-8')
    print(json.dumps(stats,indent=2))

if __name__ == '__main__': main()
