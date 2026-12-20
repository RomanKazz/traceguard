"""Evaluate a four-path rename warning at the time its ETW frame becomes available."""
import argparse
from collections import Counter, defaultdict, deque
from datetime import timedelta
import json
from pathlib import Path

from .live_ai import LiveFrames, atomic_json
from .model import FileEvent, windows_path
from .native_suite import load
from .sequences import read_rows


class RenameWarning:
    """First qualifying burst per process lifetime, using only released eligible windows."""
    def __init__(self):
        self.recent = defaultdict(deque)
        self.first = {}

    def accept(self, item, frame_qpc):
        if not item['quality']['eligible_for_model']:
            self.recent.pop((item['pid'], item['process_start_qpc']), None)
            return []
        instance = item['pid'], item['process_start_qpc']
        confirmed = []
        for raw in item['events']:
            if raw['action'] != 'rename' or raw['success'] is not True:
                continue
            event = FileEvent.from_dict(raw)
            confirmed.append((instance, event.path, event.target_path))
            if instance in self.first:
                continue
            recent = self.recent[instance]
            cutoff = event.timestamp - timedelta(seconds=2)
            while recent and recent[0][0] < cutoff:
                recent.popleft()
            recent.append((event.timestamp, event.path))
            if len({path for _, path in recent}) >= 4:
                self.first[instance] = frame_qpc
        return confirmed


def evaluate(root, scenarios):
    ready = load(root / 'transport/ready.json')
    collector = load(root / 'collector-summary.json')
    stream = LiveFrames(root.name, ready)
    rule = RenameWarning()
    observed = defaultdict(Counter)
    starts = defaultdict(list)
    with (root / 'transport/frames.jsonl').open() as frames:
        for line in frames:
            frame = json.loads(line)
            for item in stream.accept(frame):
                for instance, path, target in rule.accept(item, frame['emitted_qpc']):
                    observed[instance][path, target] += 1
            for row in frame['events']:
                if row['event_name'] == 'Process/Start':
                    starts[row['pid']].append(row['qpc'])
    if (not stream.ended or stream.raw_count != collector['exported_events']
            or stream.sequence != collector['frames'] or collector['events_lost'] != 0
            or collector['failure'] or stream.stream.windows
            or collector['session_name'] != ready['session_name']):
        raise ValueError('Incomplete or invalid capture: ' + root.name)

    # Ground truth is opened only after processing the terminal frame.
    results = []
    for name in scenarios:
        folder = root / name
        meta = load(folder / ('simulation-metadata.json' if name.startswith('simulation-') else 'metadata.json'))
        actions = read_rows(folder / 'actions.jsonl')
        begin = min(a['qpc_before'] for a in actions)
        end = max(a['qpc_after'] for a in actions)
        pid = meta['pid']
        lifetimes = starts[pid]
        if len(lifetimes) != 1 or lifetimes[0] > begin:
            raise ValueError('Ambiguous fixture lifetime')
        instance = pid, lifetimes[0]
        expected = Counter((windows_path(a['path']), windows_path(a['target_path']))
                           for a in actions if a['action'] == 'rename')
        if observed[instance] != expected:
            raise ValueError('Eligible rename evidence differs from fixture journal: ' + name)
        tick = rule.first.get(instance)
        results.append(dict(group=root.name, scenario=name, actions=len(actions), renames=sum(expected.values()),
                            first_frame_qpc=tick, delay_ms=(tick-begin)*1000/ready['qpc_frequency'] if tick is not None else None,
                            before_last_action=tick is not None and tick < end,
                            completed_at_frame=sum(a['qpc_after'] <= tick for a in actions) if tick is not None else None))
    return results


def summarize(recordings):
    trial_dir = recordings / 'v2-live-timing'
    trials = load(trial_dir / 'trials.json')
    results = []
    for trial in trials['trials']:
        if trial['status'] != 'validated':
            raise ValueError('Timing trial not validated')
        results.extend(evaluate(recordings / trial['group'], trials['scenarios']))
    for name in ('20261126T225432093Z-sequence', '20261126T230422212Z-sequence', '20261126T230953460Z-sequence'):
        results.extend(evaluate(recordings / name, ['atomic_save','batch_reformat']))
    return dict(time_basis='guest frame publication, before host processing and notification',
                  purpose='retrospective development replay', distinct_paths=4, interval_seconds=2,
                  lateness_seconds=3, completion_grace_seconds=1, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recordings', type=Path, default=Path('recordings'))
    recordings = parser.parse_args().recordings
    report = summarize(recordings)
    atomic_json(recordings / 'v2-live-timing/rename-replay.json', report)
    for r in report['results']:
        print(r['scenario'], r['delay_ms'], r['completed_at_frame'], r['before_last_action'])


if __name__ == '__main__':
    main()
