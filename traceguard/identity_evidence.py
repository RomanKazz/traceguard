"""Audit disk identity observations bound to controlled process lifetimes; never grant trust."""
import argparse
import hashlib
import json
from pathlib import Path

from .model import SHA256_RE, parse_utc, windows_path
from .native_suite import load
from .sequences import read_rows, validated_phases


def check_evidence(evidence, metadata, ready, launcher, records):
    errors = []
    if (evidence.get('schema_version') != 1 or evidence.get('source') != 'controlled_parent_process_handle'
            or evidence.get('status') != 'observation_complete' or evidence.get('trust_decision') != 'none'
            or evidence.get('same_process_alive_after_measurement') is not True):
        errors.append('Incomplete process observation')
    pid = metadata['pid']
    if any(v.get('pid') != pid for v in (evidence, ready, launcher)):
        errors.append('PID mismatch')
    if launcher.get('exit_code') != 0 or launcher.get('probe_result') != 0:
        errors.append('Launcher or child failed')
    try:
        launch, before, after, gate, phase, end, exited = [int(v) for v in (
            evidence['launch_before_qpc'], evidence['observation_before_qpc'], evidence['observation_after_qpc'],
            evidence['gate_release_qpc'], metadata['phase_start_qpc'], metadata['phase_end_qpc'], launcher['observed_exit_qpc'])]
        if not launch <= before <= after <= gate <= phase <= end <= exited:
            errors.append('Observation/phase/exit ordering mismatch')
        starts = [e for e in records if e['pid'] == pid and e['event_name'] == 'Process/Start' and launch <= e['qpc'] <= exited]
        stops = [e for e in records if e['pid'] == pid and e['event_name'] == 'Process/Stop' and launch <= e['qpc'] <= exited]
        if len(starts) != 1 or len(stops) != 1 or not starts[0]['qpc'] <= before <= after < stops[0]['qpc'] or stops[0]['qpc'] < end:
            errors.append('ETW process lifetime missing, reused or outside observation')
        if evidence['qpc_frequency'] != metadata['qpc_frequency'] or evidence['qpc_frequency'] <= 0:
            errors.append('QPC frequency mismatch')
        if parse_utc(evidence['process_start_utc']) != parse_utc(ready['process_start_utc']):
            errors.append('Process handle and child start times differ')
        if any(windows_path(v['image_path']) != windows_path(metadata['image_path']) for v in (evidence, ready)):
            errors.append('Executable paths differ')
        measurements = evidence['measurements']
        roles = {m['role']:m for m in measurements}
        if len(measurements) != 3 or set(roles) != {'process_executable', 'managed_assembly', 'missing_file_control'}:
            errors.append('Unexpected measurement roles')
            return errors
        for role in ('process_executable', 'managed_assembly'):
            m = roles[role]
            if not (before <= m['qpc_before'] <= m['qpc_after'] <= after):
                errors.append(role + ': measurement outside process observation')
            digest = m.get('sha256')
            if (m.get('status') != 'disk_sample_stable' or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)
                    or digest != m.get('second_sha256') or m.get('length_before', 0) <= 0
                    or m.get('length_before') != m.get('length_after') or m.get('open_sharing') != 'read_only_no_write_or_delete'):
                errors.append(role + ': unstable or failed disk sample')
        exe, assembly, missing = [roles[r] for r in ('process_executable', 'managed_assembly', 'missing_file_control')]
        if exe['path_origin'] != 'process_handle_MainModule' or windows_path(exe['path']) != windows_path(evidence['image_path']):
            errors.append('Executable measurement not tied to process path')
        if assembly['path_origin'] != 'child_declared_not_loader_verified' or windows_path(assembly['path']) != windows_path(ready['declared_assembly_path']):
            errors.append('Managed assembly declaration mismatch')
        if assembly['sha256'] != metadata['generator_sha256']:
            errors.append('Assembly disk sample differs from fixture generator hash')
        if (missing.get('status') != 'measurement_failed' or missing.get('sha256') is not None
                or missing.get('error') != 'FileNotFoundException'):
            errors.append('Missing-file control not recorded as failure')
    except (KeyError, TypeError, ValueError) as exc:
        errors.append('Malformed identity evidence: ' + str(exc))
    return errors


def evaluate(directory):
    # Validates actions, outputs and ETW-normalized image attribution independently.
    phases = validated_phases(directory, True)
    records = read_rows(directory / 'decoded.jsonl')
    results, failures = [], []
    paths = [directory / 'decoded.jsonl', directory / 'collector-summary.json']
    for phase in phases:
        folder = directory / phase['scenario']
        evidence = load(folder / 'identity-evidence.json')
        metadata, ready, launcher = [load(folder / name) for name in ('metadata.json', 'identity-ready.json', 'launcher-result.json')]
        errors = check_evidence(evidence, metadata, ready, launcher, records)
        failures.extend(phase['scenario'] + ': ' + error for error in errors)
        results.append(dict(scenario=phase['scenario'], verified_actions=phase['actions'], normalized_events=len(phase['events']),
                            identity_observation_valid=not errors, errors=errors,
                            measurements=evidence.get('measurements', []),
                            normalized_hashes_remain_unknown=all(e['image_sha256'] is None for e in phase['events']),
                            authorization_ready=False))
        paths.extend(folder.glob('*.json')); paths.extend(folder.glob('*.jsonl'))
    report = dict(validation_passed=not failures, failures=failures, scenarios=results,
                  source_sha256={str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                  limits=['Controlled cooperative launch; not system-wide asynchronous identity collection.',
                          'Process start is corroborated by retained parent Process, child readiness and ETW lifetime.',
                          'Hashes describe disk handles during measurement, not the image mapped at load time or process memory.',
                          'Write/delete sharing is denied during each measurement only; files can change later.',
                          'Managed assembly location is child-declared; equality with generator hash is not loader attestation.',
                          'Dependencies, injected code, signatures, hardlinks and reparse targets are not attested.',
                          'Missing-file handling was exercised; access-denied and concurrent replacement are not live-tested.',
                          'No identity is promoted to a policy grant or copied into normalized image_sha256.'])
    (directory / 'identity-report.json').write_text(json.dumps(report, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    report = evaluate(parser.parse_args().directory)
    print(json.dumps(report, indent=2))
    return int(not report['validation_passed'])


if __name__ == '__main__': raise SystemExit(main())
