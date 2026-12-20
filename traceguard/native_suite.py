"""Validate controlled runs of Windows utilities and export application-labeled telemetry."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
from .etl import convert
from .model import FileEvent, windows_path
from .policy import Policy
from .engine import RuleEngine

SCENARIOS = {'robocopy_copy','tar_create','tar_extract'}


def load(path):
    data=path.read_bytes()
    return json.loads(data.decode('utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'))


def additional_outputs(metadata, scenario):
    """Rebuild the fixture layout independently of each tool's output declaration."""
    folder = windows_path(metadata['test_directory'])
    if scenario == 'xcopy':
        return {folder + r'\copy\sample-%02d.bin' % i for i in range(metadata['file_count'])}
    name = {'sort': 'sorted.txt', 'makecab': 'sample.cab', 'expand': 'restored.bin'}[scenario]
    return {folder + '\\' + name}


def published_outputs(events):
    """Observed output paths, including publication of a successfully written temporary file."""
    observed = set()
    written = set()
    for event in events:
        path = event['path']
        if event['success'] is not True:
            written.discard(path)
            continue
        action = event['action']
        if action == 'create':
            written.discard(path)
            observed.add(path)
        elif action == 'write':
            written.add(path)
            observed.add(path)
        elif action == 'delete':
            written.discard(path)
        elif action == 'rename':
            target = event['target_path']
            from_write = path in written
            written.discard(path)
            written.discard(target)
            if from_write:
                written.add(target)
                observed.add(target)
    return observed


def evaluate(root, export_dataset=True, *, save_audit=True):
    metadata=load(root/'native-metadata.json')
    if export_dataset and metadata.get('usage') == 'held_out_live_audit_no_training':
        raise ValueError('Evaluation-only capture cannot be exported to training catalog')
    checks=load(root/'native-verification.json')
    decoder=load(root/('collector-summary.json' if (root/'collector-summary.json').exists() else 'decoder-summary.json'))
    with (root/'decoded.jsonl').open() as stream: records=[json.loads(line) for line in stream if line.strip()]
    events,normalization=convert(records)
    failures=[];dataset=[];reports=[]
    if metadata.get('source')!='windows_native_utilities' or metadata.get('label')!='benign':
        raise ValueError('Unsupported utility metadata')
    if decoder.get('events_lost')!=0: failures.append('ETW losses or missing loss count')
    scenarios = {'xcopy','sort','makecab','expand'} if metadata.get('suite') == 'additional_utilities' else SCENARIOS
    if {r['scenario'] for r in metadata['runs']}!=scenarios or len(metadata['runs'])!=len(scenarios):
        raise ValueError('Unexpected utility scenarios')
    for run in metadata['runs']:
        scenario=run['scenario'];pid=run['pid'];before=run['qpc_before'];after=run['qpc_after']
        starts=[e for e in records if e['pid']==pid and e['event_name']=='Process/Start' and before<=e['qpc']<=after]
        stops=[e for e in records if e['pid']==pid and e['event_name']=='Process/Stop' and before<=e['qpc']<=after]
        code=run['exit_code']
        if not isinstance(code,int) or (not 0<=code<8 if scenario=='robocopy_copy' else code!=0):
            failures.append(scenario+': command failed')
        if len(starts)!=1 or len(stops)!=1 or starts[0]['qpc']>=stops[0]['qpc']:
            failures.append(scenario+': ambiguous process lifetime');continue
        image=windows_path(run['image_path']);folder=windows_path(metadata['test_directory'])
        chosen=[e for e in events if e['pid']==pid and e['process_start_utc']==starts[0]['timestamp_utc']
                and e['image_path']==image and e['path'].startswith(folder+'\\')]
        expected={windows_path(p) for p in run['expected_paths']}
        if metadata.get('suite') == 'additional_utilities':
            expected_image = scenario + '.exe'
            if image.split('\\')[-1] != expected_image or expected != additional_outputs(metadata, scenario):
                failures.append(scenario + ': executable or declared outputs differ from fixture')
        observed=published_outputs(chosen)
        missing=sorted(expected-observed)
        if missing:failures.append(scenario+': outputs missing from normalized ETW')
        if not chosen:failures.append(scenario+': no attributable file events')
        if scenario not in ('tar_create', 'makecab'):
            hashes=[c for c in checks if c['scenario']==scenario]
            if (len(hashes)!=len(expected) or {windows_path(c['target']) for c in hashes}!=expected or
                any(not c['equal'] or c['source_sha256']!=c['target_sha256'] for c in hashes)):
                failures.append(scenario+': file verification incomplete or mismatched')
        policy=Policy.from_dict(dict(protected_roots=[folder],allowed_image_sha256=[],burst_file_count=4,burst_window_seconds=10))
        engine=RuleEngine(policy)
        alerts=[a.to_dict() for e in chosen for a in engine.process(FileEvent.from_dict(e))]
        for e in chosen:
            dataset.append(dict(label='benign',scenario=scenario,group_id=root.name,
                provenance='windows_native_utilities',application=Path(image.replace('\\','/')).name,
                process_instance=FileEvent.from_dict(e).process_instance,event=e))
        reports.append(dict(scenario=scenario,pid=pid,image_path=image,normalized_events=len(chosen),
            process_instance=FileEvent.from_dict(chosen[0]).process_instance if chosen else None,
            expected_outputs=len(expected),observed_outputs=len(expected&observed),missing_outputs=missing,
            alert_counts=dict(Counter(a['rule'] for a in alerts)),alerts=alerts))
    data=''.join(json.dumps(row)+'\n' for row in dataset).encode()
    report=dict(group_id=root.name,source='windows_native_utilities',label='benign',decoder=decoder,
        normalization=normalization,scenarios=reports,failures=failures,
        limits=['Scripted use of native utilities, not natural interactive user sessions.',
                'Checks confirm output content and attributable create/write events, including publication by rename of a written temporary file, not full byte-level coverage.',
                'Executable hashes are run metadata only; normalized image hashes remain unknown.'])
    if not export_dataset:
        if save_audit:
            (root/'native-audit.json').write_text(json.dumps(report,indent=2))
        return report
    (root/'labeled-events.jsonl').write_bytes(data)
    (root/'benign-report.json').write_text(json.dumps(report,indent=2))
    (root/'dataset-manifest.json').write_text(json.dumps(dict(schema_version=1,group_id=root.name,
        source='windows_native_utilities',label='benign',events=len(dataset),sha256=hashlib.sha256(data).hexdigest(),
        validation_passed=not failures,split='unassigned'),indent=2))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('directory',type=Path)
    report=evaluate(parser.parse_args().directory)
    print(json.dumps(dict(failures=report['failures'],scenarios=[{k:s[k] for k in
        ('scenario','normalized_events','expected_outputs','observed_outputs','alert_counts')} for s in report['scenarios']]),indent=2))
    return int(bool(report['failures']))

if __name__=='__main__':raise SystemExit(main())
