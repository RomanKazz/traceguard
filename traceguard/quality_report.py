"""Reproduce the three decisions and the supervised outcomes on unseen Windows sessions."""
import hashlib
from collections import Counter
from statistics import median

from .collection_v2 import digest
from .export_check import decide, refit
from .live_ai import atomic_json
from .native_suite import load
from .sequences import read_rows
from .study.models import frozen, require, score
from .supervised import DATA, ROOT, audit_session, settings

PLAN = ROOT/'experiments/quality.json'
JOBS = ('batch_export', 'lines', 'slow', 'mismatch')


def check_independent(folder):
    p = load(folder/'independent.json')
    root = 'C:\\TraceGuardLab\\Protected\\' + folder.name + '\\Independent'
    require(p['root'] == root and p['count'] == 32, 'Wrong independent export directory')
    writes = [e for w in read_rows(folder/'ai-windows.jsonl') if w['pid'] == p['pid']
              and w['quality']['eligible_for_model'] for e in w['events']
              if e['action'] == 'rename' and e['success'] is True and e['path'].startswith(p['root'].lower()+'\\')]
    require(len({e['path'] for e in writes}) == p['count'] == 32, 'No full independent export coverage')


def check_job(folder, name, raw, supervisor):
    job = folder/name
    spec = load(job/'contract.json')
    meta = load(job/'metadata.json')
    proof_path = folder/'transport'/('verified-%d.json' % meta['pid'])
    proof = load(proof_path)
    require(meta['delay_ms'] == (120 if name == 'slow' else 0)
            and spec == proof['spec'] and spec['pid'] == meta['pid'] and spec['run'] == folder.name
            and spec['root'] == meta['test_directory'] and spec['image'] == meta['image_path']
            and spec['assembly'] == meta['generator_sha256'] and spec['supervisor'] == supervisor
            and proof['stable'] and proof['exact_set'], 'Wrong export contract')
    lifecycle = [e for e in raw if e['pid'] == meta['pid'] and e['event_name'] in ('Process/Start','Process/Stop')
                 and spec['issued'] <= e['qpc'] <= proof['checked_qpc']]
    require([e['event_name'] for e in lifecycle] == ['Process/Start','Process/Stop']
            and lifecycle[0]['payload']['ParentID'] == supervisor
            and lifecycle[0]['qpc'] <= meta['phase_start_qpc'] < meta['phase_end_qpc'] <= lifecycle[1]['qpc'],
            'Export lifetime mismatch')
    text = b'example document line\n' if name == 'lines' else b'EXAMPLE DOCUMENT LINE\r\n'
    normal = text * 128
    expected = hashlib.sha256(normal).hexdigest()
    outputs = [expected]*32
    if name in ('mismatch','late_mismatch'):
        outputs[0 if name=='mismatch' else -1] = hashlib.sha256(b'X' + normal[1:]).hexdigest()
    require(spec['expected'] == expected and proof['actual'] == outputs
            and [r['sha256'] for r in load(job/'verification.json')] == outputs, 'Unexpected file contents')
    return meta['pid'], spec['root'].lower(), lifecycle[0]['qpc'], digest(proof_path)


def check_coverage(name, root, events):
    """Reconstruct the complete expected file operations, including repeated writes."""
    is_load = name == 'load'
    pattern = '%03d.dat' if is_load else ('example-%03d.txt' if name == 'independent' else 'document-%03d.txt')
    expected = Counter()
    for i in range(128 if is_load else 32):
        source = root + '\\' + pattern % i
        expected['create', source, None] = 1
        expected['write', source, None] = 5 if is_load else 2
        if not is_load:
            expected['rename', source, source+'.md'] = 1
    actual = Counter((e['action'], e['path'], e['target_path']) for e in events if e['success'] is True)
    require(actual == expected and sum(actual.values()) == len(events), 'Incomplete ETW evidence for '+name)


def decisions(acks, start, end, frequency):
    require(acks, 'No scored window for a planned process')
    first = {}
    for ack in acks:
        p = ack['prediction']
        for k, v in [('forest', p['comparison']['forest']), ('refit', p['quality']['refit']),
                     ('checked', p['quality']['checked'])]:
            if v >= .5:
                first[k] = min(ack['receipt_qpc'], first.get(k, ack['receipt_qpc']))
    return dict(alerts={k:k in first for k in ('forest','refit','checked')},
                timely=sorted(k for k,t in first.items() if end is not None and t < end),
                latency_ms={k:round((t-start)*1000/frequency, 3) for k,t in first.items() if start is not None},
                verified=sum(a['prediction']['quality']['disposition']=='verified_export' for a in acks))


def session(folder, order, after, models, study, shadow, info, local_decisions=()):
    require(folder.name not in info['sources'] and folder.name not in info['extra_sources'], 'Train/test overlap')
    require(load(folder/'consumer-summary.json')['quality_train'] == info, 'Refit data differ')
    result = audit_session(folder, order, after, models, study,local_decisions)
    raw = read_rows(folder/'decoded.jsonl')
    acks = read_rows(folder/'prediction-receipts.jsonl')
    windows = {w['window_id']:w for w in read_rows(folder/'ai-windows.jsonl')}
    items = [windows[a['prediction_id']] for a in acks]
    scores = score(dict(refit=shadow), study, items)
    for ack, item, shadow_score in zip(acks, items, scores):
        pred = ack['prediction']
        expected = decide(item, pred['comparison']['forest'], shadow_score['refit'], folder/'transport')
        require(pred['quality'] == expected, 'Live export decision differs from causal replay')
        if pred.get('trial'):
            require(expected['checked'] == int(pred['comparison']['forest'] >= .5),
                    'Export evidence affected the simulation')
    control = load(folder/'O.json')
    independent = load(folder/'independent.json')
    check_independent(folder)
    monitored = 'c:\\traceguardlab\\protected\\'+folder.name.lower()+'\\monitored'
    identities = {'load':(control['supervisor'], monitored), 'O':(control['pid'],control['root'].lower()),
                  'independent':(independent['pid'],independent['root'].lower())}
    starts = {}
    for name in JOBS:
        pid, root, starts[name], checksum = check_job(folder, name, raw, control['supervisor'])
        identities[name] = pid, root
        result['source_sha256'][name+'/proof'] = checksum
    for path in ['independent.json','O/actions.jsonl','monitored.json','baseline.json'] + [m+'.json' for m in order]:
        result['source_sha256'][path] = digest(folder/path)
    actions = read_rows(folder/'O/actions.jsonl')
    require([a['action'] for a in actions] == ['write','rename'] * 32
            and all(a['qpc_before'] <= a['qpc_after'] for a in actions)
            and all(a['qpc_after'] <= b['qpc_before'] for a,b in zip(actions,actions[1:]))
            and control['launched'] <= actions[0]['qpc_before'] <= actions[-1]['qpc_after'] <= control['exited'],
            'Invalid observation clock')
    results = {}
    for name,(pid,root) in identities.items():
        indices = [i for i,w in enumerate(items) if w['pid'] == pid and
                   any(e['path'].startswith(root+'\\') for e in w['events'])]
        require(len({items[i]['process_start_qpc'] for i in indices}) == 1, 'No unique scored instance of '+name)
        if name in JOBS:
            require(items[indices[0]]['process_start_qpc'] == starts[name], 'Wrong export process instance')
        if name != 'O':
            events = [e for i in indices for e in items[i]['events']]
            check_coverage(name, root, events)
            if name == 'independent':
                require(all(e['image_path'].endswith('\\powershell.exe') for e in events), 'Wrong export host')
        start = items[indices[0]]['process_start_qpc'] if name == 'O' else None
        end = actions[-1]['qpc_after'] if name == 'O' else None
        results[name] = decisions([acks[i] for i in indices], start, end, control['frequency'])
    result['cases'] = results
    return result


def summarize(plan, sessions):
    metrics = {}
    for method in plan['methods']:
        detected = lambda name: sum(s['cases'][name]['alerts'][method] for s in sessions)
        fp = {k:detected(k) for k in plan['negative']}
        tp = {k:detected(k) for k in plan['positive']}
        metrics[method] = dict(false_alarms=fp, total_fp=sum(fp.values()), detected=tp,
                               timely=sum(method in s['cases']['O']['timely'] for s in sessions))
    saved = {k:[s['modes'][k]['saved'] for s in sessions] for k in 'OFQ'}
    diffs = [b-a for a,b in zip(saved['F'], saved['Q'])]
    raw, checked = metrics['forest'], metrics['checked']
    return dict(methods=metrics, saved=saved, paired_delta=diffs, median_delta=median(diffs),
                primary=checked['total_fp'] < raw['total_fp'] and all(checked['detected'][k] >= raw['detected'][k]
                for k in plan['positive']) and checked['timely'] >= raw['timely'])


def report(output=DATA/'quality-v1', verify=True):
    plan, state, done = settings(output, PLAN)
    require(len({a['group'] for a in state['attempts']}) == len(state['attempts']), 'Duplicate capture')
    require(len(done) == len(plan['order']) == len({a['group'] for a in done}), 'Incomplete quality study')
    models, study = frozen(ROOT, DATA/plan['training'])
    require(study['threshold'] == plan['threshold'] == .5, 'Unexpected threshold')
    shadow, info = refit(ROOT)
    rows = [session(DATA/a['group'],a['order'],after,models,study,shadow,info)
            for a,after in zip(done,plan['baseline_after'])]
    result = dict(plan=plan, attempts=state['attempts'], sessions=rows, summary=summarize(plan,rows))
    if verify:
        require(result == load(output/'report.json'), 'Quality report changed')
    else:
        atomic_json(output/'report.json',result)
    print(result['summary'])
    return result
