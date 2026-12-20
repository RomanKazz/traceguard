"""Compare validated disk samples with a pinned lab reference during offline policy replay."""
import argparse
from collections import Counter
import json
from pathlib import Path

from .context_policy import ContextPolicy
from .identity_evidence import check_evidence
from .model import FileEvent, SHA256_RE, windows_path
from .native_suite import load
from .sequences import read_rows, sequence_features, validated_phases


def compare(reference, measurements, errors):
    roles = {'process_executable', 'managed_assembly'}
    if set(reference) != roles:
        raise ValueError('Expected reference paths and digests for both EXE and DLL')
    for target in reference.values():
        windows_path(target['path'])
        if not SHA256_RE.fullmatch(target['sha256']):
            raise ValueError('Invalid reference digest')
    if errors:
        return 'inconclusive'
    samples = {m['role']: m for m in measurements if m['role'] in roles}
    if set(samples) != roles or any(m['status'] != 'disk_sample_stable' for m in samples.values()):
        return 'inconclusive'
    for role, sample in samples.items():
        target = reference[role]
        if (windows_path(sample['path']) != windows_path(target['path'])
                or sample['sha256'] != target['sha256'].lower()):
            return 'mismatch'
    return 'match'


def replay(directory, reference):
    if reference['schema_version'] != 1:
        raise ValueError('Unsupported reference schema')
    records = read_rows(directory / 'decoded.jsonl')
    scenarios = []
    for phase in validated_phases(directory, benign=True):
        folder = directory / phase['scenario']
        metadata = load(folder / 'metadata.json')
        evidence = load(folder / 'identity-evidence.json') if (folder / 'identity-evidence.json').exists() else {}
        errors = check_evidence(evidence, metadata, load(folder / 'identity-ready.json'),
                                load(folder / 'launcher-result.json'), records) if evidence else ['Missing observation']
        status = compare(reference['files'], evidence.get('measurements', []), errors)
        policy = ContextPolicy.from_dict(dict(schema_version=1, protected_roots=[metadata['test_directory']], grants=[]))
        behavior = sequence_features(phase['events'])['exploratory_rule_alert']
        decisions = Counter()
        for raw in phase['events']:
            assessment = policy.assess(FileEvent.from_dict(raw), behavior)
            decisions[assessment['disposition']] += 1
        scenarios.append(dict(scenario=phase['scenario'], pid=metadata['pid'], disk_integrity=status,
                              observation_errors=errors, behavior_review=behavior,
                              integrity_review_required=status != 'match', dispositions=dict(decisions)))
    return dict(mode='offline_lab', recording=directory.name, reference=reference, scenarios=scenarios)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--reference', type=Path, default=Path('experiments/lab_disk_reference.json'))
    args = parser.parse_args()
    print(json.dumps(replay(args.directory, load(args.reference)), indent=2))


if __name__ == '__main__':
    main()
