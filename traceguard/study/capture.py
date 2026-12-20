"""Run reserved Windows sessions using the same evidence and receipt for every ML score."""
from ..collection_v2 import digest
from ..live_ai import atomic_json, run
from ..live_ai_report import evaluate
from ..native_suite import load
from .models import frozen, require


def collect(project, out):
    _, plan = frozen(project, out)
    index = out/'captures.json'
    stamp = digest(out/'freeze.json')
    state = load(index) if index.exists() else dict(freeze_sha256=stamp, attempts=[])
    require(state['freeze_sha256'] == stamp, 'The frozen models changed')
    completed = [a['profile'] for a in state['attempts'] if not a['error']]
    require(completed == plan['test'][:len(completed)], 'Unexpected trial order')
    reference = project/'recordings'/plan['reference']
    for profile in plan['test'][len(completed):]:
        native = profile in ('native','utilities')
        directory, summary = run(project, reference, early_complete=True, rapid=True, prioritize=True,
                                 sustained=not native, slow_control=profile == 'slow_convert',
                                 benign_suite=native, additional_utilities=profile == 'utilities',
                                 native_config=plan['native_profile'] if native else None, comparison=out)
        attempt = dict(group=directory.name, profile=profile, error=summary['failure'])
        state['attempts'].append(attempt)
        if not attempt['error']:
            try:
                report = evaluate(directory, reference)
                require(report['validation_passed'] and report['all_reference_windows_scored'],
                        'Incomplete recording ' + str(report['errors']))
                attempt['audit_sha256'] = digest(directory/'live-ai-report.json')
            except Exception as exc:
                attempt['error'] = str(exc)
                atomic_json(index, state)
                raise
        atomic_json(index, state)
        require(not attempt['error'], attempt['error'])
        print('Validated', profile, directory.name, flush=True)
