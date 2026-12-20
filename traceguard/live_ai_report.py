"""Audit live ML predictions, offline parity and round-trip guest-QPC latency."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path

from .etl import convert
from .features import extract, model_vector
from .live_ai import LiveFrames
from .ml import predict_windows
from .model import FileEvent, windows_path
from .simulation import validate_scenario
from .streaming import annotation
from .stream_replay import canonical_events, window_key
from .native_suite import evaluate as audit_native


def summarize_benign(audit, predictions):
    scenarios = []
    for run in audit['scenarios']:
        selected = [p for p in predictions if p['metadata']['process_instance'] == run['process_instance']]
        scenarios.append(dict(scenario=run['scenario'], label='benign',
                              normalized_events=run['normalized_events'], expected_outputs=run['expected_outputs'],
                              observed_outputs=run['observed_outputs'], scored_windows=len(selected),
                              false_positive_windows=sum(p['is_anomaly'] for p in selected),
                              model_false_positive=any(p['is_anomaly'] for p in selected) if selected else None,
                              mass_change_alerts=run['alert_counts'].get('mass_change', 0),
                              scores=[p['decision_function'] for p in selected]))
    return dict(scenarios=scenarios, evaluated_scenarios=sum(s['scored_windows'] > 0 for s in scenarios),
                false_positive_scenarios=sum(s['model_false_positive'] is True for s in scenarios),
                scored_windows=sum(s['scored_windows'] for s in scenarios),
                false_positive_windows=sum(s['false_positive_windows'] for s in scenarios))


def check_receipts(predictions, receipts, windows, collector):
    errors = []
    by_id = {p['prediction_id']: p for p in predictions}
    by_window = {w['window_id']: w for w in windows}
    window_ids = {w['window_id'] for w in windows if w['quality']['eligible_for_model']}
    if len(by_id) != len(predictions) or len(by_window) != len(windows) or set(by_id) != window_ids:
        errors.append('Predictions must cover exactly eligible windows with unique IDs')
    receipts_by_id = defaultdict(list)
    for receipt in receipts:
        receipts_by_id[receipt['prediction_id']].append(receipt)
    if set(receipts_by_id) != set(by_id):
        errors.append('Receipt IDs differ from prediction IDs')
    for ident, prediction in by_id.items():
        window = by_window.get(ident)
        if (window is None or window['window'] is None
                or prediction['metadata'] != window['window']['metadata']
                or prediction['released_qpc'] != window['emitted_qpc']
                or prediction['deadline_qpc'] != window['deadline_qpc']
                or prediction['response'] != 'notification_only'):
            errors.append('Prediction does not match its closed source window')
        found = receipts_by_id[ident]
        if len(found) != 1:
            errors.append('Prediction lacks exactly one guest receipt')
            continue
        receipt = found[0]
        if receipt['prediction'] != prediction:
            errors.append('Guest acknowledged different prediction content')
        if not prediction['released_qpc'] <= receipt['receipt_qpc'] <= collector['end_qpc']:
            errors.append('Prediction receipt is outside live capture interval')
    return errors


def check_warnings(signals, receipts, collector, consumer):
    observed = {r['warning']['warning_id']: r for r in receipts}
    if not (len(signals) == len(receipts) == len(observed) == collector['warnings_received'] == consumer['warnings']):
        raise ValueError('Missing or duplicate rapid warning receipt')
    for signal in signals:
        ack = observed.get(signal['warning_id'])
        if (not ack or ack['warning'] != signal
                or not signal['frame_qpc'] <= ack['receipt_qpc'] <= collector['end_qpc']):
            raise ValueError('Rapid warning or guest receipt does not match replay')


def evaluate(directory, model_dir, *, save=True):
    import joblib
    load = lambda name: json.loads((directory / name).read_text(encoding='utf-8-sig'))
    lines = lambda name: [json.loads(line) for line in (directory / name).read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    consumer, collector, ready = load('consumer-summary.json'), load('collector-summary.json'), load('transport/ready.json')
    if consumer.get('failure') or consumer.get('predictions_revoked'):
        # A failed unfiltered trace can contain gigabytes of unread callbacks.
        raise ValueError('Capture failed or predictions revoked: ' + str(consumer.get('failure')))
    raw, frames = lines('decoded.jsonl'), lines('transport/frames.jsonl')
    windows, predictions, receipts = lines('ai-windows.jsonl'), lines('ai-predictions.jsonl'), lines('prediction-receipts.jsonl')
    errors = []
    if (consumer.get('failure') is not None or consumer.get('predictions_revoked') is not False
            or consumer.get('terminal_frame_received') is not True or consumer.get('pending_windows_at_end') != 0):
        errors.append('Consumer failed, revoked predictions or has unclosed windows')
    if collector.get('failure') is not None or collector.get('events_lost') != 0 or collector.get('session_still_active') is not False:
        errors.append('Collector failed, lost events or left its session active')
    if ready.get('filter_policy') is not None:
        if (collector.get('filter_policy') != ready['filter_policy']
                or collector.get('filter_kept') != collector['exported_events']
                or collector.get('filter_seen', -1) < collector['exported_events']):
            errors.append('Source filter identity or counters do not match')
    if (ready['session_name'] != collector['session_name'] or ready['qpc_frequency'] != collector['qpc_frequency']
            or ready['source'] != 'live_etw_with_guest_qpc'):
        errors.append('Guest session/clock/source mismatch')
    if ([f['sequence'] for f in frames] != list(range(1, len(frames) + 1))
            or [f['kind'] for f in frames] != ['batch'] * (len(frames) - 1) + ['end']
            or any(f['events_lost'] != 0 or f['failure'] is not None for f in frames)):
        errors.append('Invalid transport sequence, losses or terminal frame')
    if [event for f in frames for event in f['events']] != raw:
        errors.append('Transport events differ from collector journal')
    if (len(raw) != collector['exported_events'] or len(raw) != consumer['raw_events']
            or len(frames) != consumer['frames'] or len(frames) != collector['frames']
            or len(predictions) != consumer['predictions'] or len(windows) != consumer['windows']
            or len(receipts) != collector['predictions_received']):
        errors.append('Journal counts differ from summaries')
    errors.extend(check_receipts(predictions, receipts, windows, collector))
    rapid = consumer.get('streaming_settings', {}).get('rapid', False)
    if consumer.get('streaming_settings', {}).get('early_complete') or rapid:
        # A receipt is meaningful only after the actual batch carrying the evidence.
        playback = LiveFrames(directory.name, ready, **consumer['streaming_settings'])
        replayed, available = [], {}
        for frame in frames:
            for item in playback.accept(frame):
                item['window_id'] = '%06d' % (len(replayed) + 1)
                available[item['window_id']] = frame['emitted_qpc']
                replayed.append(item)
        if replayed != windows or not playback.ended:
            errors.append('Early window release does not reproduce from recorded batches')
        if any(r['receipt_qpc'] < available.get(r['prediction_id'], math.inf) for r in receipts):
            errors.append('Prediction acknowledged before its evidence batch')
        if rapid:
            warnings = lines('warning-receipts.jsonl')
            check_warnings(playback.rapid.signals, warnings, collector, consumer)
    digest = hashlib.sha256((model_dir / 'model.joblib').read_bytes()).hexdigest()
    expected_digest = json.loads((model_dir / 'report.json').read_text())['model_sha256']
    if (digest != expected_digest or digest != consumer['model_sha256'] or consumer['model_refit']
            or not consumer['model_unchanged'] or any(p['model_sha256'] != digest for p in predictions)):
        raise ValueError('Frozen model identity differs')
    bundle = joblib.load(model_dir / 'model.joblib')
    offline, stats = convert(raw)
    root = windows_path(ready['protected_root']) + '\\'
    offline = [e for e in offline if e['path'].startswith(root) or (e['target_path'] and e['target_path'].startswith(root))]
    online = [e for w in windows for e in w['events']]
    if canonical_events(offline) != canonical_events(online):
        errors.append('Live normalized events differ from offline normalization')
    reference = extract([annotation(directory.name, event) for event in offline])
    expected = {window_key(w): w for w in reference}
    actual = {window_key(w['window']): w['window'] for w in windows if w['window'] is not None}
    if len(actual) != sum(w['window'] is not None for w in windows):
        errors.append('Duplicate process window in live output')
    if set(expected) != set(actual) or any(model_vector(expected[k]) != model_vector(actual[k]) for k in expected.keys() & actual.keys()):
        errors.append('Live feature windows differ from offline features')
    scores = {window_key(w): s for w, s in zip(reference, predict_windows(bundle, reference))}
    for prediction in predictions:
        ref = scores.get(window_key(dict(metadata=prediction['metadata'])))
        if (ref is None or not math.isfinite(prediction['decision_function'])
                or abs(ref['decision_function'] - prediction['decision_function']) > 1e-12
                or ref['is_anomaly'] is not prediction['is_anomaly']):
            errors.append('Live score differs from frozen offline score')
    timing = defaultdict(list)
    for event in raw:
        timing[(event['pid'], event['timestamp_utc'], event['event_name'])].append(event['qpc'])
    receipts_by_id = {r['prediction_id']: r for r in receipts}
    windows_by_id = {w['window_id']: w for w in windows}
    scenarios = []
    frequency = ready['qpc_frequency']
    grace = consumer.get('streaming_settings', {}).get('completion_grace_seconds', 1)
    ms = lambda ticks: ticks * 1000 / frequency
    folders = [] if any(consumer.get(k) for k in ('benign_suite', 'response_pair', 'trial_order')) else ['edit', 'simulation-32', 'simulation-128']
    if consumer.get('sustained_workload'):
        if rapid:
            folders[1:1] = ['atomic_save', 'batch_reformat', 'batch_convert']
            if consumer.get('comparison'):
                folders.insert(4, 'batch_export')
        folders.append('simulation-paced')
    for folder in folders:
        simulation = folder.startswith('simulation-')
        meta = load(folder + ('/simulation-metadata.json' if simulation else '/metadata.json'))
        actions = lines(folder + '/actions.jsonl')
        local_errors = []
        if meta['qpc_frequency'] != frequency:
            local_errors.append('Fixture clock frequency differs')
        if folder != 'edit':
            chosen, simulation_errors = validate_scenario(raw, online, meta, actions, load(folder + '/verification.json'),
                                                         expected_label='simulation' if simulation else 'benign')
            local_errors.extend(simulation_errors)
            begin, end = meta['phase_start_qpc'], meta['phase_end_qpc']
        else:
            begin, end = min(a['qpc_before'] for a in actions), max(a['qpc_after'] for a in actions)
            starts = [r for r in raw if r['pid'] == meta['pid'] and r['event_name'] == 'Process/Start' and r['qpc'] < begin]
            chosen = [e for e in online if len(starts) == 1 and e['pid'] == meta['pid']
                      and e['process_start_utc'] == starts[0]['timestamp_utc']
                      and e['path'].startswith(windows_path(meta['test_directory']) + '\\')]
            if len(starts) != 1:
                local_errors.append('Edit process lifetime is ambiguous')
            for a in actions:
                if not any(e['action'] == a['action'] and e['success'] is True
                           and e['path'] == windows_path(a['path'])
                           and any(a['qpc_before'] <= q <= a['qpc_after']
                                   for q in timing[(e['pid'], e['timestamp_utc'], 'FileIO/' + e['action'].capitalize())]) for e in chosen):
                    local_errors.append('Edit action not covered by confirmed ETW event')
            # Windows saved the final content digest after the workload returned.
            verification = load('edit-verification.json')
            if (not verification['matches_expected']
                    or verification['sha256'] != hashlib.sha256(b'first draft\nrevision\nrevision').hexdigest()
                    or windows_path(verification['path']) != windows_path(meta['test_directory'] + '\\notes.txt')):
                local_errors.append('Edit output content does not match expected text')
        instances = {FileEvent.from_dict(e).process_instance for e in chosen}
        selected = [p for p in predictions if p['metadata']['process_instance'] in instances]
        observations = []
        for p in selected:
            receipt = receipts_by_id.get(p['prediction_id'])
            if receipt is None:
                continue
            item = windows_by_id[p['prediction_id']]
            relevant = any(e in chosen for e in item['events'])
            if not relevant:
                continue
            when = receipt['receipt_qpc']
            observations.append(dict(prediction_id=p['prediction_id'], is_anomaly=p['is_anomaly'],
                                     decision_function=p['decision_function'], receipt_qpc=when,
                                     first_action_to_guest_receipt_ms=ms(when - begin),
                                     window_end_to_guest_receipt_ms=ms(when - (p['deadline_qpc'] - grace * frequency)),
                                     window_release_to_guest_receipt_ms=ms(when - p['released_qpc']),
                                     host_inference_ms=p['host_inference_ms'], received_before_phase_end=when < end,
                                     actions_completed_before_receipt=sum(a['qpc_after'] <= when for a in actions)))
        if not observations:
            local_errors.append('No live prediction covers this fixture phase')
        if local_errors:
            errors.append(folder + ': ' + '; '.join(local_errors))
        scenarios.append(dict(scenario=folder, label=meta['label'], actions=len(actions),
                              phase_events=len(chosen), phase_duration_ms=ms(end - begin),
                              predictions=observations, errors=local_errors))
    benign_results = None
    if consumer.get('benign_suite'):
        audit = audit_native(directory, export_dataset=False, save_audit=save)
        errors.extend(audit['failures'])
        benign_results = summarize_benign(audit, predictions)
        scenarios = benign_results['scenarios']
        if benign_results['evaluated_scenarios'] != (4 if consumer.get('additional_utilities') else 3):
            errors.append('Not all benign scenarios have live predictions')
    if consumer.get('response_pair'):
        from .cooperative_report import audit_pair
        scenarios = audit_pair(directory, frames, raw, online, ready, predictions, consumer.get('streaming_settings'))
    report = dict(schema_version=1, group_id=directory.name, validation_passed=not errors, errors=errors,
                  benign_evaluation=benign_results,
                  source_filter=ready.get('filter_policy', 'unfiltered'),
                  streaming_settings=consumer.get('streaming_settings', dict(lateness_seconds=3, completion_grace_seconds=1)),
                  live=True, model_sha256=digest, model_refit=False, collector=collector,
                  normalized_events=len(online), scored_windows=len(predictions),
                  reference_windows=len(reference), all_reference_windows_scored=(
                      len(predictions) == len(reference) and
                      {window_key(dict(metadata=p['metadata'])) for p in predictions} == set(expected)),
                  quality_rejections=dict(Counter(reason for w in windows for reason in w['quality']['reasons'])),
                  offline_parity_passed=not any('offline' in e for e in errors), normalization=stats,
                  scenarios=scenarios,
                  limits=['Model runs on Mac during Windows ETW collection; receipt time is measured by Windows QPC.',
                          'Offline parity uses the exported journal; with source filtering it is not a comparison against all unfiltered OS events. Fixture action coverage is checked independently.',
                          'Receipt is an upper bound on prediction publication including transport and polling, not UI display time.',
                          'Model windows include fixture setup, not only the labeled simulation phase.',
                          'This is a small controlled trial, not attack recall or deployment false-positive evaluation.',
                          'Notifications only; no operations or processes are blocked.'])
    report['source_sha256'] = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                             for name in ('decoded.jsonl', 'transport/frames.jsonl', 'ai-windows.jsonl',
                                          'ai-predictions.jsonl', 'prediction-receipts.jsonl', 'consumer-summary.json', 'collector-summary.json')}
    if consumer.get('trial_order'):
        report['limits'][-1] = 'The separate supervisor may stop only its own fresh laboratory child. See supervised trial audit.'
    if rapid:
        report['rapid_receipts'] = warnings
        report['source_sha256']['warning-receipts.jsonl'] = hashlib.sha256((directory/'warning-receipts.jsonl').read_bytes()).hexdigest()
        report['limits'].append('Rapid warnings assume ordered callbacks. A subsequent inversion invalidates the run.')
    if save:
        (directory / 'live-ai-report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


def print_audit(report, *, include_scenarios=False):
    fields = ['validation_passed', 'all_reference_windows_scored', 'scored_windows', 'reference_windows', 'errors']
    if include_scenarios:
        fields.append('scenarios')
    print(json.dumps({key: report[key] for key in fields}, indent=2 if include_scenarios else None))
    return 0 if report['validation_passed'] and report['all_reference_windows_scored'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--model', type=Path, default=Path('recordings/isolation-forest-v1'))
    args = parser.parse_args()
    report = evaluate(args.directory, args.model)
    return print_audit(report, include_scenarios=True)


if __name__ == '__main__':
    raise SystemExit(main())
