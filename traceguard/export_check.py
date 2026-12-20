"""A second decision layer for completed, explicitly registered laboratory exports."""
import re

from .collection_v2 import digest
from .native_suite import load
from .sequences import read_rows
from .study.models import fit, require, vector

HASH = re.compile('[a-f0-9]{64}')


def refit(project):
    """Shadow experiment: old features, with earlier false alarms labelled as ordinary."""
    plan = load(project/'experiments/quality.json')
    root = project/'recordings'
    sources = {}
    for folder, checksum in plan['historical_controls'].items():
        path = root/folder/'report.json'
        require(digest(path) == checksum, 'Changed development data')
        report = load(path)
        if folder == 'comparison-v1':
            for case in report['cases']:
                if case['scenario'] == 'batch_export':
                    name = case['group']
                    sources[name] = load(root/name/'live-ai-report.json')['source_sha256']['ai-windows.jsonl']
        else:
            for session in report['sessions']:
                sources[session['group']] = session['source_sha256']['ai-windows.jsonl']
    extra = []
    for group, checksum in sources.items():
        folder = root/group
        meta = load(folder/'batch_export/metadata.json')
        require(meta['label'] == 'benign' and meta['scenario'] == 'batch_export'
                and digest(folder/'ai-windows.jsonl') == checksum, 'Unexpected calibration export')
        windows = [w for w in read_rows(folder/'ai-windows.jsonl') if w['pid'] == meta['pid']
                   and w['quality']['eligible_for_model']]
        require(len({w['process_start_qpc'] for w in windows}) == 1, 'Export identity ambiguous')
        for w in windows:
            require(all(e['path'].startswith(meta['test_directory'].lower()+'\\') for e in w['events']),
                    'Mixed export paths')
            extra.append(((group, w['window']['metadata']['process_instance']), 0, vector(w)))
    require(len(sources) == 10, 'Missing earlier exports')
    models, info = fit(project, load(project/'experiments/comparison.json'), extra=extra)
    require(set(sources).isdisjoint(info['sources']), 'Repeated development group')
    info.update(extra_sources=sources, extra_windows=len(extra))
    return models['forest'], info


def verified(item, evidence):
    """Unknown, incomplete, unbound or delayed evidence must leave the original alert intact."""
    if not isinstance(evidence, dict):
        return False
    try:
        job = evidence['spec']
        group = item['window']['metadata']['group_id']
        root = job['root'].lower()
        ticks = [job['issued'], item['process_start_qpc'], evidence['checked_qpc'], item['emitted_qpc']]
        if (any(type(x) is not int or x <= 0 for x in [*ticks, job['supervisor'], job['pid'], item['pid']])
                or job['supervisor'] == job['pid']):
            return False
        if (job['run'] != group or job['pid'] != item['pid']
                or not 0 < job['issued'] <= item['process_start_qpc'] < evidence['checked_qpc'] <= item['emitted_qpc']
                or evidence['stable'] is not True or evidence['exact_set'] is not True
                or not all(HASH.fullmatch(job[k]) for k in ('binary','assembly','expected'))
                or not re.fullmatch(r'c:\\traceguardlab\\protected\\sequence-[a-f0-9]{32}', root)
                or job['count'] != 32 or job['suffix'] != '.md'
                or evidence['actual'] != [job['expected']] * job['count']):
            return False
        sources = {root+'\\document-%03d.txt' % i for i in range(job['count'])}
        image = job['image'].lower()
        if image != r'c:\traceguardlab\sequenceworkloads\traceguard.sequenceworkloads.exe':
            return False
        for e in item['events']:
            if (e['pid'] != job['pid'] or e['image_path'] != image or e['success'] is not True
                    or e['action'] not in ('create', 'write','rename') or e['path'] not in sources):
                return False
            expected = e['path'] + job['suffix'] if e['action'] == 'rename' else None
            if e['target_path'] != expected:
                return False
        return bool(item['events'])
    except (KeyError, AttributeError, TypeError, ValueError):
        return False


def decide(item, forest, refitted, transport):
    path = transport/f"verified-{item['pid']}.json"
    try:
        evidence = load(path) if forest >= .5 else None
    except (OSError, ValueError):
        evidence = None
    match = verified(item, evidence)
    return dict(refit=refitted, checked=int(forest >= .5 and not match),
                disposition='verified_export' if match else ('alert' if forest >= .5 else 'ordinary'))
