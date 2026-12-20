"""Validate a child-process ETW probe using QPC intervals and precise UTC samples."""
import argparse
import json
from pathlib import Path
from .model import parse_utc, windows_path


def validate(records, metadata, workload, clocks):
    pid = metadata['pid']
    freq = metadata['qpc_frequency']
    selected = [e for e in records if e['pid'] == pid]
    starts = [e for e in selected if e['event_name'] == 'Process/Start']
    stops = [e for e in selected if e['event_name'] == 'Process/Stop']
    results = []
    clock_errors = []
    used_brackets = []
    for action in workload:
        opcode = {'write': 'FileIO/Write', 'delete': 'FileIO/Delete', 'rename': 'FileIO/Rename'}[action['action']]
        matching = [e for e in selected if e['event_name'] == opcode
                    and e['payload'].get('FileName')
                    and windows_path(e['payload']['FileName']) == windows_path(action['path'])
                    and action['qpc_before'] <= e['qpc'] <= action['qpc_after']]
        for event in matching:
            sample = min(clocks, key=lambda s: abs((s['qpc_before'] + s['qpc_after']) / 2 - event['qpc']))
            used_brackets.append((sample['qpc_after'] - sample['qpc_before']) / freq * 1e6)
            offset = (event['qpc'] - (sample['qpc_before'] + sample['qpc_after']) / 2) / freq
            error = (parse_utc(event['timestamp_utc']) - parse_utc(sample['utc'])).total_seconds() - offset
            clock_errors.append(error * 1000)
        results.append(dict(action=action['action'], path=action['path'], matches_in_qpc_interval=len(matching)))
    all_qpc = [x[k] for x in workload for k in ('qpc_before', 'qpc_after')]
    lifecycle_ok = (len(starts) == 1 and len(stops) == 1 and
                    starts[0]['qpc'] <= min(all_qpc) <= max(all_qpc) <= stops[0]['qpc'])
    return dict(pid=pid, process_start_events=starts, process_stop_events=stops,
                lifecycle_brackets_workload=lifecycle_ok,
                expected_actions=len(results), matched_actions=sum(r['matches_in_qpc_interval'] == 1 for r in results),
                actions=results, etw_utc_minus_precise_utc_ms=clock_errors,
                matched_clock_sample_brackets_us=used_brackets,
                max_clock_sample_bracket_us=max((s['qpc_after']-s['qpc_before']) / freq * 1e6 for s in clocks),
                limitations=['QPC interval matching measures event placement, not detector latency.',
                             'Process metadata is independently logged by the child; general OS identity resolution remains unfinished.',
                             'Rename target and operation result are not validated.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    root = parser.parse_args().directory
    def load(name):
        return json.loads((root / name).read_text(encoding='utf-8-sig'))
    def lines(name):
        return [json.loads(line) for line in (root / name).read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    report = validate(lines('decoded.jsonl'), load('child-metadata.json'), lines('workload-qpc.jsonl'), load('clocks.json'))
    (root / 'child-validation.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in {'process_start_events','process_stop_events','actions'}}, indent=2))
    return 0 if report['lifecycle_brackets_workload'] and report['matched_actions'] == report['expected_actions'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
