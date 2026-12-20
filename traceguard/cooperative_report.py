"""Audit the two counterbalanced fixture pairs, signal provenance and final file contents."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from .cooperative import Responder
from .live_ai import LiveFrames, atomic_json
from .model import windows_path
from .native_suite import load
from .sequences import read_rows
from .simulation import validate_scenario
from .rename_replay import RenameWarning


def check(condition, error):
    if not condition:
        raise ValueError(error)


def verify_files(meta, actions):
    """Verify each of the fixed 32 names against known fixture bytes and its action pair."""
    expected_original = hashlib.sha256(b'A' * (1024 * 1024)).hexdigest()
    expected_changed = hashlib.sha256(b'B' * (1024 * 1024)).hexdigest()
    files = meta['evidence']
    check(len(files) == 32 and len(actions) % 2 == 0, 'Invalid fixture count')
    changed = len(actions) // 2
    check(changed <= 32, 'Excess operations')
    for i, item in enumerate(files):
        path = windows_path(meta['root']) + ('\\fixture-%03d.txt' % i)
        target = path + '.simulated'
        check(windows_path(item['path']) == path and windows_path(item['target']) == target,
              'Unexpected fixture path')
        if i < changed:
            write, rename = actions[2*i:2*i+2]
            check(write['action'] == 'write' and rename['action'] == 'rename' and
                  windows_path(write['path']) == windows_path(rename['path']) == path and
                  windows_path(rename['target_path']) == target, 'Action journal differs from fixture order')
            check(item['original_hash'] is None and item['changed_hash'] == expected_changed, 'Invalid modified file')
        else:
            check(item['changed_hash'] is None and item['original_hash'] == expected_original, 'Invalid preserved file')
    return changed


def audit_pair(directory, frames, raw, online, ready, predictions, settings=None):
    # Replay exactly the same decision logic in scratch channels. Registering both up front
    # is equivalent for these unique roots since registration preceded any phase renames.
    entries = {}
    reproduced = {}
    benign = load(directory/'batch_reformat/metadata.json')
    benign_rule = RenameWarning()
    rapid = (settings or {}).get('rapid', False)
    with TemporaryDirectory() as scratch:
        transport = Path(scratch)
        for mode in ('observe','respond'):
            entries[mode] = load(directory/'transport'/mode/'entry.json')
            (transport/mode).mkdir()
            atomic_json(transport/mode/'entry.json', entries[mode])
        replay = Responder(transport)
        stream = LiveFrames(directory.name, ready, **(settings or {}))
        serial = 0
        for frame in frames:
            released = stream.accept(frame)
            for warning in stream.new_warnings:
                replay.accept_warning(warning)
            for item in released:
                serial += 1
                item['window_id'] = '%06d' % serial
                if not rapid:
                    replay.accept(item, frame['emitted_qpc'])
                benign_rule.accept(item, frame['emitted_qpc'])
        for mode in entries:
            signal = transport/mode/'signal.json'
            actual = directory/'transport'/mode/'signal.json'
            reproduced[mode] = load(signal) if signal.exists() else None
            check((load(actual) if actual.exists() else None) == reproduced[mode], 'Signal replay mismatch')
    folder = directory/'batch_reformat'
    actions = read_rows(folder/'actions.jsonl')
    _, errors = validate_scenario(raw, online, benign, actions, load(folder/'verification.json'), expected_label='benign')
    check(not errors, 'Benign control failed: ' + str(errors))
    results = [dict(scenario='batch_reformat', actions=len(actions), changed=32,
                    behavior_flagged=any(pid == benign['pid'] for pid, _ in benign_rule.first),
                    registered=False)]
    if rapid:
        results[0]['rapid_flagged'] = any(w['pid'] == benign['pid'] for w in stream.rapid.signals)
    for mode, entry in entries.items():
        folder = directory/mode
        meta = load(folder/'response.json')
        actions = read_rows(folder/'actions.jsonl')
        changed = verify_files(meta, actions)
        check(meta['mode'] == mode and all(meta[k] == entry[k] for k in ('nonce','root','pid','image')),
              'Endpoint or mode mismatch')
        begin, end = meta['phase_start'], meta['phase_end']
        starts = [r for r in raw if r['pid'] == meta['pid'] and r['event_name'] == 'Process/Start']
        stops = [r for r in raw if r['pid'] == meta['pid'] and r['event_name'] == 'Process/Stop']
        check(len(starts) == len(stops) == 1 and starts[0]['qpc'] < begin <= end < stops[0]['qpc'],
              'Ambiguous fixture lifetime')
        pid = meta['pid']
        events = [e for e in online if e['pid'] == pid and e['process_start_utc'] == starts[0]['timestamp_utc']
                  and e['image_path'] == windows_path(entry['image'])]
        timing = {}
        for r in raw:
            if r['pid'] == pid:
                timing.setdefault((r['event_name'], r['timestamp_utc']), []).append(r['qpc'])
        last = begin
        for a in actions:
            check(last <= a['qpc_before'] <= a['qpc_after'] <= end, 'Invalid action interval')
            last = a['qpc_after']
            check(any(e['action'] == a['action'] and e['path'] == windows_path(a['path']) and e['success'] is True
                      and (a['action'] != 'rename' or e['target_path'] == windows_path(a['target_path']))
                      and any(a['qpc_before'] <= q <= a['qpc_after'] for q in
                              timing.get(('FileIO/'+a['action'].capitalize(),e['timestamp_utc']), []))
                      for e in events), 'Action missing from confirmed trace')
        receipt, signal = meta['receipt'], reproduced[mode]
        freq = meta['frequency']
        check(freq == ready['qpc_frequency'], 'Clock mismatch')
        if receipt is not None:
            check(signal and signal['process_start_qpc'] == starts[0]['qpc'] and
                  begin <= signal['frame_qpc'] <= receipt <= end, 'Invalid receipt')
        if mode == 'respond' and receipt is not None:
            check(last <= receipt and changed < 32, 'Unexpected processing after stop')
        else:
            check(changed == 32, 'Unexpected partial fixture')
        results.append(dict(scenario=mode, actions=len(actions), changed=changed, intact=32-changed,
                            signal_emitted=signal is not None, receipt_qpc=receipt,
                            v2_flagged=any(p['is_anomaly'] for p in predictions if
                                           p['metadata']['process_instance'].startswith(str(pid)+'@')),
                            signal_available_ms=(signal['frame_qpc'] - begin)*1000/freq if signal else None,
                            publication_to_receipt_ms=(receipt - signal['frame_qpc'])*1000/freq if receipt is not None else None,
                            receipt_ms=(receipt - begin)*1000/freq if receipt is not None else None))
    return results


def summarize(project, out=None, *, save=True):
    from .live_ai_report import evaluate
    root = project/'recordings'
    out = out or root/'cooperative-pairs'
    plan = load(out/'plan.json')
    check([t['order'] for t in plan['trials']] == ['AB','BA'], 'Missing planned pair')
    check(len({t['group'] for t in plan['trials']}) == 2, 'Repeated recording')
    pairs = []
    for trial in plan['trials']:
        folder = root/trial['group']
        consumer = load(folder/'consumer-summary.json')
        check(consumer['response_pair'] == trial['order'] and not trial['failure'], 'Invalid pair or capture')
        check(consumer['streaming_settings'].get('early_complete', False) == plan.get('early_complete', False),
              'Release policy differs from pair plan')
        check(consumer['streaming_settings'].get('rapid', False) == plan.get('rapid', False),
              'Rapid policy differs from pair plan')
        report = evaluate(folder, root/'isolation-forest-v2-pilot', save=save)
        check(report['validation_passed'] and report['all_reference_windows_scored'], str(report['errors']))
        reread = load(folder/'independent-hashes.json')
        check(len(reread) == 64, 'Incomplete independent hash audit')
        for mode in ('observe','respond'):
            files = load(folder/mode/'response.json')['evidence']
            expected = {}
            for index, sample in enumerate(files):
                name = 'fixture-%03d.txt' % index
                if sample['changed_hash']:
                    name += '.simulated'
                expected[index] = (name, sample['changed_hash'] or sample['original_hash'])
            measured = {row['index']:(row['name'], row['hash']) for row in reread if row['mode'] == mode}
            check(expected == measured, 'Independent file audit disagrees with fixture')
        order = sorted(('observe','respond'), key=lambda m: load(folder/m/'response.json')['phase_start'])
        check(order == (['observe','respond'] if trial['order']=='AB' else ['respond','observe']), 'Wrong execution order')
        pairs.append(dict(independently_hashed_files=len(reread), group=folder.name, order=trial['order'], scenarios=report['scenarios'],
                          events_lost=report['collector']['events_lost']))
    if save:
        atomic_json(out/'report.json', dict(pairs=pairs))
    return pairs


if __name__ == '__main__':
    print(summarize(Path.cwd()))
