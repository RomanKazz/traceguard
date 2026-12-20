"""Validate bounded behavior simulations and score with a frozen local model."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from .etl import convert
from .features import extract
from .ml import predict_windows, baseline_flags
from .model import FileEvent, windows_path
from .native_suite import load


def validate_scenario(records, normalized, metadata, actions, verification, expected_label='simulation'):
    errors=[];pid=metadata['pid'];count=metadata['count']
    if expected_label not in ('simulation', 'benign') or metadata.get('label')!=expected_label or count not in (32,128):
        raise ValueError('Not a supported bounded phase or label')
    start,end=metadata['phase_start_qpc'],metadata['phase_end_qpc']
    starts=[e for e in records if e['pid']==pid and e['event_name']=='Process/Start' and e['qpc']<start]
    if len(starts)!=1:return [],['Missing or ambiguous process start']
    if any(e['pid']==pid and e['event_name'] in {'Process/Start','Process/Stop'} and start<=e['qpc']<=end for e in records):
        return [],['Process lifetime changes inside labeled phase']
    timing=defaultdict(list)
    for e in records:
        if e['pid']==pid:timing[(e['timestamp_utc'],e['event_name'])].append(e['qpc'])
    root=windows_path(metadata['test_directory']);image=windows_path(metadata['image_path'])
    chosen=[e for e in normalized if e['pid']==pid and e['process_start_utc']==starts[0]['timestamp_utc']
            and e['image_path']==image and e['path'].startswith(root+'\\')
            and any(start<=q<=end for q in timing[(e['timestamp_utc'],'FileIO/'+e['action'].capitalize())])]
    expected_targets={windows_path(a['target_path']) for a in actions if a['action']=='rename'}
    if len(actions)!=2*count or len(expected_targets)!=count:errors.append('Unexpected action journal shape')
    if (len(verification)!=count or {windows_path(v['target_path']) for v in verification}!=expected_targets
        or any(v['original_exists'] or v['sha256']!=metadata['expected_sha256'] for v in verification)):
        errors.append('Final fixture verification failed')
    for a in actions:
        if not start<=a['qpc_before']<=a['qpc_after']<=end:errors.append('Action outside phase');continue
        matched=[e for e in chosen if e['action']==a['action'] and e['path']==windows_path(a['path'])
                 and any(a['qpc_before']<=q<=a['qpc_after'] for q in timing[(e['timestamp_utc'],'FileIO/'+e['action'].capitalize())])]
        if (not matched or any(e['success'] is not True for e in matched)
            or (a['action']=='rename' and any(e['target_path']!=windows_path(a['target_path']) for e in matched))):
            errors.append('Unverified action: '+a['action']+' '+a['path'])
    return chosen,errors


def evaluate(directory, model_dir):
    import joblib
    model_path=model_dir/'model.joblib'
    original=load(model_dir/'report.json')
    digest=hashlib.sha256(model_path.read_bytes()).hexdigest()
    if digest!=original['model_sha256']:raise ValueError('Frozen model checksum mismatch')
    # Only the locally created trusted artifact is loaded. No fitting is performed.
    bundle=joblib.load(model_path)
    decoder=load(directory/'decoder-summary.json')
    if decoder.get('events_lost')!=0:raise ValueError('Missing quality evidence or ETW losses')
    records=[json.loads(line) for line in (directory/'decoded.jsonl').read_text().splitlines() if line.strip()]
    normalized,stats=convert(records)
    labeled=[];validation=[]
    for count in (32,128):
        root=directory/('simulation-'+str(count));meta=load(root/'simulation-metadata.json')
        actions=[json.loads(line) for line in (root/'actions.jsonl').read_text().splitlines() if line.strip()]
        chosen,errors=validate_scenario(records,normalized,meta,actions,load(root/'verification.json'))
        validation.append(dict(scenario=meta['scenario'],fixtures=count,actions=len(actions),events=len(chosen),errors=errors))
        for e in chosen:labeled.append(dict(group_id=directory.name,process_instance=FileEvent.from_dict(e).process_instance,
            label='simulation',scenario=meta['scenario'],provenance='bounded_behavior_simulation',event=e))
    (directory/'simulation-validation.json').write_text(json.dumps(validation,indent=2))
    if any(v['errors'] for v in validation):raise ValueError('Simulation validation failed; see simulation-validation.json')
    windows=extract(labeled,bundle['window_seconds'])
    scores=predict_windows(bundle,windows)
    flags=baseline_flags(windows,labeled,bundle['config'])
    predictions=[dict(metadata=w['metadata'],**score,baseline=flag) for w,score,flag in zip(windows,scores,flags)]
    results=[]
    for v in validation:
        selected=[p for p in predictions if v['scenario'] in p['metadata']['scenarios']]
        results.append(dict(**v,windows=len(selected),model_alert_windows=sum(p['is_anomaly'] for p in selected),
            mass_change_alert_windows=sum(p['baseline']['mass_change'] for p in selected),
            model_alert=any(p['is_anomaly'] for p in selected),mass_change_alert=any(p['baseline']['mass_change'] for p in selected)))
    report=dict(group_id=directory.name,label='simulation',model_sha256=digest,model_refit=False,threshold=bundle.get('decision_threshold', 0.0),
        decoder=decoder,normalization=stats,scenarios=results,
        limits=['Behavior simulation is not real malware or an exploit; no attack recall is established.',
                'Only self-created disposable files were modified; no encryption, persistence or network behavior.',
                'Setup events are excluded using the independently logged phase interval.',
                'Scoring is offline; neither prevention nor detection latency is measured.',
                'This held-out simulation was not used for threshold selection or model fitting.'])
    for name,rows in [('simulation-events.jsonl',labeled),('simulation-features.jsonl',windows),('simulation-predictions.jsonl',predictions)]:
        (directory/name).write_text(''.join(json.dumps(r)+'\n' for r in rows))
    (directory/'simulation-report.json').write_text(json.dumps(report,indent=2))
    # A separate manifest prevents these examples from entering the benign-only training catalog.
    (directory/'simulation-manifest.json').write_text(json.dumps(dict(label='simulation',group_id=directory.name,
        validation_passed=True,events=len(labeled),windows=len(windows),model_sha256=digest),indent=2))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('directory',type=Path)
    parser.add_argument('--model',type=Path,default=Path('recordings/isolation-forest-v1'))
    args=parser.parse_args();report=evaluate(args.directory,args.model)
    print(json.dumps(report['scenarios'],indent=2))

if __name__=='__main__':main()
