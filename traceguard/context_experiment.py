"""Replay real unknown identities and explicitly hypothetical permission scenarios."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .context_policy import ContextPolicy
from .model import FileEvent
from .native_suite import load


# These are placeholders, NOT measured executable hashes or trust assertions.
HYPOTHETICAL_ALLOWED = 'a' * 64
HYPOTHETICAL_UNLISTED = 'b' * 64


def evaluate(directory):
    report = load(directory / 'sequence-report.json')
    if report.get('validation_passed') is not True:
        raise ValueError('Sequence capture must pass validation')
    project = directory.parent.parent
    for name, digest in report['source_sha256'].items():
        if hashlib.sha256((project / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Source trace changed')
    rows = [json.loads(s) for s in (directory / 'sequence-events.jsonl').read_text().splitlines() if s.strip()]
    # Reproduce normalized phase events rather than trusting unchecksummed exports.
    from .sequences import validated_phases
    phases = validated_phases(directory, True) + validated_phases(project / 'recordings/20261111T230904503Z', False)
    expected = [(p['group_id'], p['scenario'], e) for p in phases for e in p['events']]
    if [(r['group_id'], r['scenario'], r['event']) for r in rows] != expected:
        raise ValueError('Development events do not reproduce from source traces')
    outcomes = []
    for scenario in report['scenarios']:
        chosen = [r['event'] for r in rows if r['group_id'] == scenario['group_id'] and r['scenario'] == scenario['scenario']]
        folder = directory / scenario['scenario'] if scenario['label'] == 'benign' else project / 'recordings' / scenario['group_id'] / ('simulation-' + scenario['scenario'].split('_')[-1])
        meta = load(folder / ('metadata.json' if scenario['label'] == 'benign' else 'simulation-metadata.json'))
        root = meta['test_directory']
        definitions = [
            ('observed_identity', None, root),
            ('hypothetical_allowed', HYPOTHETICAL_ALLOWED, root),
            ('hypothetical_unlisted', HYPOTHETICAL_UNLISTED, root),
            ('hypothetical_wrong_directory', HYPOTHETICAL_ALLOWED, root + '\\other-subdirectory')]
        # Recompute the behavioral observation from the validated events.
        from .sequences import sequence_features
        behavior = sequence_features(chosen)['exploratory_rule_alert']
        for mode, digest, grant_root in definitions:
            policy = ContextPolicy.from_dict(dict(schema_version=1, protected_roots=[root], grants=[dict(
                image_sha256=HYPOTHETICAL_ALLOWED, root=grant_root, actions=['create', 'write', 'rename', 'delete'])]))
            assessments = []
            for raw in chosen:
                event = dict(raw)
                if mode != 'observed_identity': event['image_sha256'] = digest
                assessments.append(policy.assess(FileEvent.from_dict(event), behavior_alert=behavior))
            outcomes.append(dict(scenario=scenario['scenario'], label=scenario['label'], mode=mode,
                                 identity_evidence='observed_normalized_trace' if mode == 'observed_identity' else 'synthetic_counterfactual_not_verified',
                                 policy=dict(protected_root=root, grant_root=grant_root),
                                 events=len(chosen), behavior_alert=behavior,
                                 authorization_counts=dict(Counter(a['authorization'] for a in assessments)),
                                 disposition_counts=dict(Counter(a['disposition'] for a in assessments))))
    result = dict(schema_version=1, validation_passed=True, mode='offline_development', outcomes=outcomes,
                  source_sha256={name:hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                 for name in ('sequence-report.json', 'sequence-events.jsonl')},
                  limitations=['Hypothetical hashes are placeholders, not evidence about these executable images.',
                               'All actual trace image hashes remain unknown; no real application is granted trust.',
                               'Behavior is a phase-wide retrospective flag, not a per-operation online decision.',
                               'Allowed behavior stays suspicious; compromised allowed apps are not made safe.',
                               'Policy uses lexical paths; reparse points, hardlinks and loaded DLL integrity are not verified.',
                               'No blocking, process termination or network isolation is performed.'])
    (directory / 'context-report.json').write_text(json.dumps(result, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    report = evaluate(args.directory.resolve())
    for row in report['outcomes']:
        print(row['scenario'], row['mode'], row['disposition_counts'])


if __name__ == '__main__': main()
