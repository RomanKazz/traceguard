"""Bounded conversion of a controlled probe, using its explicit process metadata.

This is not a general OS-wide process resolver. Create/open and rename events
are retained in decoded.jsonl but not emitted here because their semantics or
required target path cannot be established from the decoded record alone.
"""
import argparse
import json
from pathlib import Path
from .model import FileEvent, parse_utc, windows_path


def normalize(records, metadata):
    begin = parse_utc(metadata['started_utc'])
    end = parse_utc(metadata['finished_utc'])
    start = parse_utc(metadata['process_start_utc'])
    root = windows_path(metadata['test_directory'])
    process_pid = metadata['pid']
    invalidated = False
    for record in records:
        time = parse_utc(record['timestamp_utc'])
        if record['pid'] != process_pid or not begin <= time <= end:
            continue
        if record['event_name'] in {'Process/Start', 'Process/Stop'}:
            invalidated = True
        if invalidated or time < start:
            continue
        action = {'FileIO/Write': 'write', 'FileIO/Delete': 'delete'}.get(record['event_name'])
        if action is None:
            continue
        path = record['payload'].get('FileName')
        if not isinstance(path, str) or not path:
            continue
        path = windows_path(path)
        if not path.startswith(root.rstrip('\\') + '\\'):
            continue
        event = dict(timestamp_utc=record['timestamp_utc'], pid=process_pid,
                     process_start_utc=metadata['process_start_utc'],
                     image_path=metadata['image_path'], image_sha256=metadata['image_sha256'],
                     action=action, path=path, target_path=None,
                     source='etw_traceevent_with_probe_metadata', success=None)
        FileEvent.from_dict(event)
        yield event


def compare(events, workload):
    results = []
    for action in workload:
        if action['action'] not in {'create_and_write', 'delete'}:
            continue
        expected = 'write' if action['action'] == 'create_and_write' else 'delete'
        candidates = [e for e in events if e['action'] == expected
                      and windows_path(e['path']) == windows_path(action['path'])]
        matches = [e for e in candidates if parse_utc(action['before_utc'])
                   <= parse_utc(e['timestamp_utc']) <= parse_utc(action['after_utc'])]
        results.append(dict(action=expected, path=action['path'],
                            matches_by_path=len(candidates),
                            matches_in_action_interval=len(matches),
                            offsets_from_action_end_ms=[round((parse_utc(e['timestamp_utc']) -
                                parse_utc(action['after_utc'])).total_seconds() * 1000, 6)
                                for e in candidates]))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    root = args.directory
    metadata = json.loads((root / 'metadata.json').read_text(encoding='utf-8-sig'))
    with (root / 'decoded.jsonl').open(encoding='utf-8-sig') as stream:
        events = list(normalize((json.loads(line) for line in stream if line.strip()), metadata))
    with (root / 'normalized.jsonl').open('w', encoding='utf-8') as stream:
        for event in events:
            stream.write(json.dumps(event) + '\n')
    workload = [json.loads(line) for line in (root / 'workload.jsonl').read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    report = {'normalized_events': len(events), 'comparison': compare(events, workload),
              'limitations': ['Only the metadata-identified probe process is converted.',
                              'Create/open and rename events are not normalized.',
                              'Operation results remain unknown; success is null.']}
    (root / 'validation.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))

if __name__ == '__main__':
    main()
