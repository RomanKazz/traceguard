"""Reproducible exploratory Isolation Forest experiment with recording-level holdout."""
import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import platform
import time
from .dataset import catalog
from .features import FEATURE_NAMES, SCHEMA_VERSION, extract, model_vector
from .model import FileEvent, parse_utc
from .engine import RuleEngine
from .policy import Policy


def partition(rows, config):
    train_list, test_list = config['train_groups'], config['test_groups']
    train, test = set(train_list), set(test_list)
    if not train or not test or train & test or len(train)!=len(train_list) or len(test)!=len(test_list):
        raise ValueError('Train and test groups must be nonempty, unique and disjoint')
    observed={r['metadata']['group_id'] for r in rows}
    if observed != train | test:
        raise ValueError('Split must cover exactly the available groups')
    training=[r for r in rows if r['metadata']['group_id'] in train]
    testing=[r for r in rows if r['metadata']['group_id'] in test]
    if any(r['metadata']['label']!='benign' for r in training):
        raise ValueError('This novelty experiment trains on benign examples only')
    return training, testing


def load_verified(recordings, feature_dir, config):
    source=catalog(recordings)
    if source['rejected'] or not source['groups']:raise ValueError('Invalid dataset catalog')
    manifest=json.loads((feature_dir/'manifest.json').read_text())
    data=(feature_dir/'features.jsonl').read_bytes()
    if hashlib.sha256(data).hexdigest()!=manifest['sha256']:raise ValueError('Feature checksum mismatch')
    if (manifest['schema_version']!=SCHEMA_VERSION or config['feature_schema_version']!=SCHEMA_VERSION
        or manifest['feature_order']!=list(FEATURE_NAMES) or manifest['window_seconds']!=config['window_seconds']):
        raise ValueError('Feature schema or window mismatch')
    group_info=[{k:g[k] for k in ('group_id','source','events','sha256')} for g in source['groups']]
    if group_info!=manifest['source_groups']:raise ValueError('Features are stale relative to recordings')
    labeled=[]
    for g in source['groups']:
        with (recordings/g['group_id']/'labeled-events.jsonl').open() as stream:
            labeled.extend(json.loads(line) for line in stream if line.strip())
    rows=[json.loads(line) for line in data.splitlines() if line.strip()]
    if rows!=extract(labeled,config['window_seconds']):raise ValueError('Features do not reproduce from source events')
    if len(rows)!=manifest['windows']:raise ValueError('Feature count mismatch')
    return rows,labeled,manifest


def baseline_flags(rows, labeled, config):
    """Replay the actual rule engine; map its alerts onto the same scoring windows."""
    policy = Policy.from_dict(config['baseline'])
    engines = defaultdict(lambda: RuleEngine(policy))
    alerts = defaultdict(list)
    for raw in sorted(labeled,key=lambda r:parse_utc(r['event']['timestamp_utc'])):
        group=raw['group_id']
        event = FileEvent.from_dict(raw['event'])
        for alert in engines[group].process(event):
            alerts[group, alert.process_instance].append((event.timestamp, alert.rule))
    result=[]
    for row in rows:
        m=row['metadata'];start=parse_utc(m['window_start_utc']);end=parse_utc(m['window_end_utc'])
        matched = {rule for when, rule in alerts[m['group_id'], m['process_instance']] if start <= when < end}
        result.append(dict(mass_change='mass_change' in matched, policy_violation='policy_violation' in matched))
    return result



def predict_windows(bundle, rows):
    if bundle['feature_order'] != list(FEATURE_NAMES) or bundle['feature_schema_version'] != SCHEMA_VERSION:
        raise ValueError('Saved model feature schema mismatch')
    if any(r['schema_version'] != SCHEMA_VERSION or r['metadata']['window_seconds'] != bundle['window_seconds'] for r in rows):
        raise ValueError('Input window schema or duration differs from trained model')
    threshold = bundle.get('decision_threshold', 0.0)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold):
        raise ValueError('Decision threshold must be finite')
    if not rows:
        return []
    scores = bundle['model'].decision_function([model_vector(r) for r in rows])
    if len(scores) != len(rows) or not all(math.isfinite(score) for score in scores):
        raise ValueError('Expected one finite score per input window')
    return [dict(decision_function=float(score), is_anomaly=bool(score < threshold)) for score in scores]


def run(recordings, feature_dir, config_path, output):
    if output.exists() and any(output.iterdir()):
        raise ValueError('Output is not empty. Use --output with a new directory to preserve the model.')
    import joblib
    import sklearn
    from sklearn.ensemble import IsolationForest
    config=json.loads(config_path.read_text())
    rows,labeled,manifest=load_verified(recordings,feature_dir,config)
    training,testing=partition(rows,config)
    # No scaling, feature selection, threshold search or fitting on held-out windows.
    model=IsolationForest(**config['model'])
    began=time.perf_counter();model.fit([model_vector(r) for r in training]);fit_seconds=time.perf_counter()-began
    decisions=model.decision_function([model_vector(r) for r in rows])
    flags=baseline_flags(rows,labeled,config)
    predictions=[]
    for row,decision,baseline in zip(rows,decisions,flags):
        predictions.append(dict(metadata=row['metadata'],split='train' if row['metadata']['group_id'] in config['train_groups'] else 'test',
            decision_function=float(decision),is_anomaly=bool(decision<0),baseline=baseline))
    metrics={}
    for split in ('train','test'):
        chosen=[p for p in predictions if p['split']==split]
        benign=[p for p in chosen if p['metadata']['label']=='benign']
        metrics[split]=dict(windows=len(chosen),benign_windows=len(benign),
            anomaly_alerts_on_benign=sum(p['is_anomaly'] for p in benign),
            mass_change_alert_windows=sum(p['baseline']['mass_change'] for p in benign),
            policy_violation_windows=sum(p['baseline']['policy_violation'] for p in benign))
    output.mkdir(parents=True,exist_ok=True)
    artifact=output/'model.joblib'
    joblib.dump(dict(model=model,feature_order=list(FEATURE_NAMES),window_seconds=config['window_seconds'],
                     feature_schema_version=SCHEMA_VERSION,config=config),artifact)
    report=dict(experiment=config['name'],config=config,metrics=metrics,feature_sha256=manifest['sha256'],
        source_groups=manifest['source_groups'],model_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        versions=dict(python=platform.python_version(),sklearn=sklearn.__version__,joblib=joblib.__version__),
        fit_seconds=fit_seconds,actual_training_samples=int(model.max_samples_),decision_threshold=0,
        positive_attack_examples=sum(r['metadata']['label']!='benign' for r in rows),
        limits=['Exploratory experiment: held-out records were previously inspected during feature development; this is not a blind benchmark.',
                'Only benign examples; attack recall, precision, ROC-AUC and attack detection accuracy are undefined here.',
                'Three held-out windows in one recording cannot estimate deployment false-positive rates.',
                'Default threshold is fixed before scoring, not selected using holdout results.',
                'Offline normalized features may include later completions; no online detection latency is measured.',
                'Training diagnostics are in-sample and do not estimate generalization.'])
    (output/'report.json').write_text(json.dumps(report,indent=2))
    (output/'predictions.jsonl').write_text(''.join(json.dumps(p)+'\n' for p in predictions))
    (output/'config.json').write_text(json.dumps(config,indent=2))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recordings',type=Path,default=Path('recordings'))
    parser.add_argument('--features',type=Path,default=Path('recordings/features-1s'))
    parser.add_argument('--config',type=Path,default=Path('experiments/isolation_forest_v1.json'))
    parser.add_argument('--output',type=Path,default=Path('recordings/isolation-forest-v1'))
    args=parser.parse_args()
    report=run(args.recordings,args.features,args.config,args.output)
    print(json.dumps(report['metrics'],indent=2))

if __name__=='__main__':main()
