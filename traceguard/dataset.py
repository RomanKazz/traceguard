"""Catalog validated recording groups without splitting correlated events."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from .model import FileEvent


def is_evaluation_only(directory):
    path = directory / 'native-metadata.json'
    if not path.exists():
        return False
    try:
        return json.loads(path.read_text(encoding='utf-8-sig')).get('usage') == 'held_out_live_audit_no_training'
    except (OSError, ValueError):
        return False


def check_group(directory):
    if is_evaluation_only(directory):
        raise ValueError('Evaluation-only group cannot enter training catalog')
    manifest = json.loads((directory/'dataset-manifest.json').read_text())
    report = json.loads((directory/'benign-report.json').read_text())
    if manifest.get('validation_passed') is not True or report.get('failures') != []:
        raise ValueError('Run did not pass scenario validation')
    if report.get('decoder',{}).get('events_lost') != 0:
        raise ValueError('Missing loss information or lost ETW events')
    origin = manifest.get('source', 'controlled_windows_etw')
    allowed = {'controlled_windows_etw': {'edit','backup','rename_edit','failures'},
               'windows_native_utilities': {'robocopy_copy','tar_create','tar_extract'}}
    if origin not in allowed:
        raise ValueError('Unknown dataset provenance')
    group = manifest['group_id']
    if group != directory.name or report.get('group_id') != group:
        raise ValueError('Recording group mismatch')
    data = (directory/'labeled-events.jsonl').read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest['sha256']:
        raise ValueError('Labeled data checksum mismatch')
    scenarios = Counter()
    count = 0
    for line in data.decode('utf-8').splitlines():
        if not line.strip(): continue
        row = json.loads(line)
        if row.get('group_id') != group or row.get('label') != 'benign':
            raise ValueError('Event label or group mismatch')
        if row.get('scenario') not in allowed[origin]:
            raise ValueError('Unknown scenario')
        if origin == 'windows_native_utilities' and row.get('provenance') != origin:
            raise ValueError('Native utility provenance mismatch')
        event = FileEvent.from_dict(row['event'])
        if row.get('process_instance') != event.process_instance:
            raise ValueError('Process identity mismatch')
        count += 1
        scenarios[row['scenario']] += 1
    if count != manifest['events'] or not count:
        raise ValueError('Event count mismatch or empty group')
    if dict(scenarios) != {s['scenario']:s['normalized_events'] for s in report['scenarios']}:
        raise ValueError('Scenario counts differ from validation report')
    return dict(group_id=group,source=origin, variant=manifest.get('variant'), events=count,
                sha256=manifest['sha256'], generator_sha256=manifest.get('generator_sha256'),
                scenarios=dict(scenarios), split='unassigned',
                mass_change_alerts=sum(s['alert_counts'].get('mass_change',0) for s in report['scenarios']))


def catalog(root):
    groups, rejected, excluded = [], [], []
    candidates = [p for p in root.iterdir() if p.is_dir() and
                  ((p/'dataset-manifest.json').exists() or (p/'backup'/'metadata.json').exists() or (p/'native-metadata.json').exists())]
    for directory in sorted(candidates):
        if is_evaluation_only(directory):
            excluded.append(dict(group_id=directory.name, reason='reserved_live_evaluation'))
            continue
        try: groups.append(check_group(directory))
        except (ValueError,KeyError,OSError,TypeError) as error:
            rejected.append(dict(group_id=directory.name,reason=str(error)))
    return dict(schema_version=1,groups=groups,rejected=rejected,excluded=excluded,total_groups=len(groups),
                total_events=sum(g['events'] for g in groups),labels=['benign'] if groups else [],
                split_policy='Keep all events of each recording together. No split assigned yet.',
                limitations=['All scenarios are controlled workloads; native utilities and custom generators have separate provenance.',
                             'Controlled utility usage is not representative of natural user sessions.',
                             'Only benign examples: attack recall and classification quality cannot be estimated.'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('recordings',type=Path)
    root=parser.parse_args().recordings
    report=catalog(root)
    (root/'dataset-catalog.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
    return int(bool(report['rejected']) or not report['groups'])

if __name__=='__main__': raise SystemExit(main())
