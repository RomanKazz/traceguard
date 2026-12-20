"""Verify a preexisting-process experiment against independent workload evidence."""
import argparse
import json
from pathlib import Path
from .etl import convert
from .model import windows_path


def validate(directory):
    def obj(name): return json.loads((directory / name).read_text(encoding='utf-8-sig'))
    def rows(name):
        with (directory / name).open(encoding='utf-8-sig') as stream:
            return [json.loads(line) for line in stream if line.strip()]
    records, metadata = rows('decoded.jsonl'), obj('child-metadata.json')
    pid = metadata['pid']
    baseline, _ = convert(records)
    output, stats = convert(records, obj('process-snapshot.json'))
    failures = []
    if any(e['pid'] == pid and e['event_name'] == 'Process/Start' for e in records):
        failures.append('Probe started inside recording')
    if any(e['pid'] == pid for e in baseline):
        failures.append('Baseline unexpectedly resolved the probe')
    matched = []
    for action in rows('workload-qpc.jsonl'):
        hits = [e for e in output if e['pid'] == pid and e['action'] == action['action']
                and e['path'] == windows_path(action['path'])]
        if len(hits) != 1:
            failures.append('Expected exactly one match: ' + action['path'])
            continue
        event = hits[0]
        if (event['success'] is not True or event['process_start_utc'] != metadata['process_start_utc']
            or event['image_path'] != windows_path(metadata['image_path'])
            or (action['action'] == 'rename' and event['target_path'] != windows_path(action['target_path']))):
            failures.append('Identity, target or status mismatch: ' + action['path'])
            continue
        matched.append(event)
    return dict(pid=pid, verified_actions=len(matched), failures=failures, stats=stats, events=matched)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    directory = parser.parse_args().directory
    report = validate(directory)
    (directory / 'existing-validation.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k != 'events'}, indent=2))
    return int(bool(report['failures']))

if __name__ == '__main__': raise SystemExit(main())
