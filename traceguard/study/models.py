"""Train challengers exclusively on prior labelled ETW recordings."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import math
import ntpath

from ..collection_v2 import digest
from ..features import FEATURE_NAMES, model_vector
from ..live_ai import atomic_json
from ..ml import load_verified, partition
from ..model import parse_utc
from ..native_suite import load
from ..sequences import read_rows


EXTRA = ('changed_extensions', 'appended_extensions', 'writes_before_rename')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def vector(item):
    """Only numeric relationships within one window. Never expose a name to ML."""
    writes, changed, appended, paired = {}, set(), set(), set()
    for event in item['events']:
        path = event['path']
        if event['success'] is not True:
            writes.pop(path, None)
            continue
        if event['action'] == 'write':
            writes[path] = parse_utc(event['timestamp_utc'])
            continue
        when = writes.pop(path, None)
        if event['action'] != 'rename':
            continue
        target = event['target_path']
        if when is not None and when < parse_utc(event['timestamp_utc']):
            paired.add(path)
        if ntpath.splitext(path)[1] != ntpath.splitext(target)[1]:
            changed.add(path)
            if target.startswith(path + '.'):
                appended.add(path)
    return model_vector(item['window']) + [len(changed), len(appended), len(paired)]


def training(project, plan):
    root = project / 'recordings'
    config = load(project / 'experiments/isolation_forest_v1.json')
    windows, events, manifest = load_verified(root, root / 'features-1s', config)
    old_train, _ = partition(windows, config)
    require(plan['include_original_benign_train_only'], 'Unexpected training plan')
    grouped = defaultdict(list)
    for e in events:
        grouped[e['group_id'], e['process_instance']].append(e['event'])
    samples, sources = [], {}
    for window in old_train:
        m = window['metadata']
        start, end = parse_utc(m['window_start_utc']), parse_utc(m['window_end_utc'])
        key = m['group_id'], m['process_instance']
        rows = [e for e in grouped[key] if start <= parse_utc(e['timestamp_utc']) < end]
        require(len(rows) == m['observed_events'] and m['label'] == 'benign', 'Legacy window mismatch')
        samples.append((key, 0, vector(dict(window=window, events=rows))))
    for g in manifest['source_groups']:
        if g['group_id'] in config['train_groups']:
            sources[g['group_id']] = g['sha256']
    for group in plan['train_live']:
        directory = root / group
        report = load(directory / 'live-ai-report.json')
        require(group not in sources and report['group_id'] == group and report['validation_passed']
                and report['all_reference_windows_scored'] and not (directory/'native-metadata.json').exists()
                and not load(directory/'consumer-summary.json').get('response_pair'), 'Invalid training capture')
        sources[group] = digest(directory / 'live-ai-report.json')
        require(digest(directory/'ai-windows.jsonl') == report['source_sha256']['ai-windows.jsonl'],
                'Training window checksum mismatch')
        items = read_rows(directory/'ai-windows.jsonl')
        eligible = {x['window_id']:x for x in items if x['quality']['eligible_for_model']}
        used = set()
        for scenario in report['scenarios']:
            name, label = scenario['scenario'], scenario['label']
            require(label in ('benign', 'simulation') and name in plan['scenarios'] and name != 'batch_export'
                    and (label == 'simulation') == name.startswith('simulation-'), 'Invalid training label')
            for prediction in scenario['predictions']:
                ident = prediction['prediction_id']
                require(ident in eligible and ident not in used, 'Overlapping phase labels')
                used.add(ident)
                item = eligible[ident]
                m = item['window']['metadata']
                require(m['group_id'] == group, 'Foreign training window')
                samples.append(((group, m['process_instance']), int(label == 'simulation'), vector(item)))
    return samples, sources


def fit(project, plan, *, extra=()):
    samples, sources = training(project, plan)
    samples.extend(extra)
    return fit_samples(samples, plan, sources)


def fit_samples(samples, plan, sources=None):
    """Refit the same models from anonymous process IDs and numerical vectors."""
    import numpy as np
    from scipy.sparse import csr_matrix
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    # Give each process run equal weight within a class, regardless of its duration.
    counts = Counter(key for key, _, _ in samples)
    labels = {key:y for key,y,_ in samples}
    classes = Counter(labels.values())
    require(len(classes) == 2 and all(labels[key] == y for key,y,_ in samples), 'Mixed or absent classes')
    weights = [len(samples) / (2 * counts[key] * classes[y]) for key,y,_ in samples]
    X = np.array([x for _,_,x in samples], dtype=float)
    y = [label for _,label,_ in samples]
    models = {}
    for key, width in [('lr14', len(FEATURE_NAMES)), ('lr17', X.shape[1])]:
        pipe = make_pipeline(StandardScaler(with_mean=False),
                             LogisticRegression(solver='liblinear', max_iter=1000, random_state=plan['seed']))
        pipe.fit(csr_matrix(X[:, :width]), y, standardscaler__sample_weight=weights,
                 logisticregression__sample_weight=weights)
        require(max(pipe[-1].n_iter_) < 1000, 'Logistic regression failed to converge')
        models[key] = pipe
    models['forest'] = RandomForestClassifier(n_estimators=100, max_depth=5, min_samples_leaf=2,
                                               random_state=plan['seed'], n_jobs=1).fit(X, y, sample_weight=weights)
    info = dict(sources=sources or {}, windows=len(samples), positive_windows=sum(y), processes=len(counts),
                positive_processes=classes[1], features=list(FEATURE_NAMES)+list(EXTRA))
    return models, info


def score(models, plan, items):
    from scipy.sparse import csr_matrix
    if not items:
        return []
    X = [vector(item) for item in items]
    results = [dict(suffix=int(x[-2] >= plan['rule_min_paths'])) for x in X]
    for name, model in models.items():
        scores = model.predict_proba(csr_matrix([x[:model.n_features_in_] for x in X]))[:, 1]
        require(len(scores) == len(X) and all(math.isfinite(s) and 0 <= s <= 1 for s in scores), 'Invalid score')
        for row, value in zip(results, scores):
            row[name] = round(float(value), 12)
    return results


def freeze(project, out):
    import joblib
    import sklearn
    plan = load(project / 'experiments/comparison.json')
    models, info = fit(project, plan)
    out.mkdir(exist_ok=False)
    joblib.dump(models, out / 'models.joblib')
    atomic_json(out / 'freeze.json', dict(plan=plan, train=info, sklearn=sklearn.__version__,
                sha256=digest(out / 'models.joblib'), frozen_utc=datetime.now(timezone.utc).isoformat()))
    return info


def frozen(project, out):
    import joblib
    info = load(out / 'freeze.json')
    plan = load(project / 'experiments/comparison.json')
    require(info['plan'] == plan and digest(out/'models.joblib') == info['sha256']
            and digest(project/'recordings'/plan['reference']/'model.joblib') == plan['reference_sha256'],
            'Plan or frozen comparison models changed')
    return joblib.load(out/'models.joblib'), plan
