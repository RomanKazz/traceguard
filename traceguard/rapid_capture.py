"""Collect the preregistered rapid warning trials on a configured Parallels lab."""
import argparse
from pathlib import Path

from .collection_v2 import digest
from .cooperative import collect
from .live_ai import atomic_json, run
from .native_suite import load


def protocol(project):
    source = project / 'experiments/rapid.json'
    plan = load(source)
    model = project / 'recordings' / plan['model']
    if (digest(model / 'model.joblib') != plan['model_sha256']
            or load(model / 'freeze.json')['decision_threshold'] != plan['threshold']):
        raise ValueError('Frozen v2 differs from rapid protocol')
    return dict(plan=plan, plan_sha256=digest(source),
                detector_sha256=digest(project / 'traceguard/rapid.py'))


def capture(project, out, *, resume=False):
    state = protocol(project)
    plan = state['plan']
    if resume:
        prior = load(out / 'captures.json')
        if not all(prior[k] == v for k,v in state.items()) or (out / 'pairs').exists():
            raise ValueError('Different protocol or pairs already started')
        state = prior
        if state['captures'] and state['captures'][-1]['failure']:
            state.setdefault('excluded', []).append(state['captures'].pop())
        if [t['kind'] for t in state['captures']] != plan['trials'][:len(state['captures'])]:
            raise ValueError('Unexpected trial order')
    else:
        out.mkdir(exist_ok=False)
        state['captures'] = []
    atomic_json(out / 'captures.json', state)
    for kind in plan['trials'][len(state['captures']):-2]:
        native = kind in ('native', 'utilities')
        directory, summary = run(project, project / 'recordings' / plan['model'],
                                 sustained=kind == 'mixed', benign_suite=native,
                                 additional_utilities=kind == 'utilities',
                                 native_config=plan['native_profile'] if native else None, **plan['settings'])
        state['captures'].append(dict(kind=kind, group=directory.name, failure=summary['failure']))
        atomic_json(out / 'captures.json', state)
        if summary['failure']:
            raise ValueError(summary['failure'])
    collect(project, out / 'pairs', early_complete=True, rapid=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('recordings/rapid-v1'))
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    capture(Path.cwd(), args.output, resume=args.resume)
