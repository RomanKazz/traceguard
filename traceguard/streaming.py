"""Bounded-lateness ETW normalization and immutable feature windows.

Caller supplies arrivals/ticks from the SAME QPC clock as the events. This module
does not infer arrival times from an ETL file or establish ETW completeness.
"""
from collections import Counter
from datetime import timedelta
import heapq
import ntpath

from .features import EPOCH, _microseconds, extract
from .model import FileEvent, parse_utc, windows_path


class StreamInvalid(RuntimeError):
    """Published results from this stream must no longer be trusted."""


class FeatureStream:
    def __init__(self, group_id, protected_root, qpc_frequency, anchor_qpc, anchor_utc,
                 lateness_seconds=3, completion_grace_seconds=1, window_seconds=1,
                 max_buffered=200_000, max_pending=200_000, rapid=None, on_completed=None):
        for value in (qpc_frequency, lateness_seconds, window_seconds,
                      max_buffered, max_pending):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError('Clock, bounds and capacities must be positive integers')
        if isinstance(completion_grace_seconds, bool) or not isinstance(completion_grace_seconds, int) or completion_grace_seconds < 0:
            raise ValueError('Completion grace must be a nonnegative integer')
        if not isinstance(group_id, str) or not group_id:
            raise ValueError('Missing recording identity')
        self.group = group_id
        self.root = windows_path(protected_root)
        self.frequency = qpc_frequency
        self.anchor_qpc = anchor_qpc
        self.anchor_us = _microseconds(parse_utc(anchor_utc))
        self.lateness = lateness_seconds * qpc_frequency
        self.grace = completion_grace_seconds * qpc_frequency
        self.width = window_seconds * 1_000_000
        self.window_seconds = window_seconds
        self.max_buffered, self.max_pending = max_buffered, max_pending
        self.now = None
        self.watermark = None
        self.processing_qpc = anchor_qpc
        self.heap, self.deadlines = [], []
        self.sequence = 0
        self.active, self.pending, self.windows = {}, {}, {}
        self.stats = Counter()
        self.invalid_reason = None
        self.rapid = rapid
        self.on_completed = on_completed
        self.ordered_through = None

    def invalidate(self, reason):
        self.invalid_reason = reason
        raise StreamInvalid(reason)

    def _check(self):
        if self.invalid_reason is not None:
            raise StreamInvalid(self.invalid_reason)

    def _inside(self, path):
        try:
            return windows_path(path).startswith(self.root + '\\')
        except ValueError:
            return False

    def push(self, record, received_qpc):
        """Insert a copied raw event and return windows closed by this arrival."""
        self._check()
        qpc = record['qpc']
        if received_qpc < qpc:
            self.invalidate('Event arrives before its own QPC timestamp')
        if self.now is not None and received_qpc < self.now:
            self.invalidate('Arrival clock moved backwards')
        if self.watermark is not None and qpc <= self.watermark:
            self.invalidate('Event arrived behind committed watermark; prior results invalid')
        # ETW UTC and QPC must describe one stable timeline. Allow timestamp rounding.
        expected_us = self.anchor_us + (qpc - self.anchor_qpc) * 1_000_000 // self.frequency
        if abs(_microseconds(parse_utc(record['timestamp_utc'])) - expected_us) > 10:
            self.invalidate('Event UTC/QPC clocks disagree by more than 10 microseconds')
        if len(self.heap) >= self.max_buffered:
            self.invalidate('Reordering buffer capacity exceeded')
        self.sequence += 1
        copied = dict(record, payload=dict(record.get('payload', {})))
        heapq.heappush(self.heap, (qpc, self.sequence, copied))
        if self.rapid is not None:
            # An opt-in order contract. Keep ties open. Any inversion revokes the run.
            self.ordered_through = qpc - 1
        self.stats['raw_events'] += 1
        self.stats['peak_buffered_events'] = max(self.stats['peak_buffered_events'], len(self.heap))
        return self.advance(received_qpc)

    def advance(self, now_qpc, *, early_complete=False):
        """Tick even during silence. No fabricated events or partial-window scoring."""
        self._check()
        if self.now is not None and now_qpc < self.now:
            self.invalidate('Arrival clock moved backwards')
        self.now = now_qpc
        watermark = now_qpc - self.lateness
        if self.ordered_through is not None:
            watermark = max(watermark, self.ordered_through)
        emitted = []
        while self.heap and self.heap[0][0] <= watermark:
            qpc = self.heap[0][0]
            # Equal-QPC records retain input order and are all handled before closing.
            emitted.extend(self._close(qpc - 1))
            self.processing_qpc = qpc
            while self.heap and self.heap[0][0] == qpc:
                self._process(heapq.heappop(self.heap)[2])
        emitted.extend(self._close(watermark))
        if early_complete and self.grace and self.deadlines:
            emitted.extend(self._release_complete(watermark))
        self.watermark = watermark
        return emitted

    def _release_complete(self, watermark):
        """Only shorten the completion wait. Never shorten the delivery allowance."""
        # Account for the 10 us UTC/QPC tolerance used when admitting records.
        safe_end = watermark - (10 * self.frequency + 999_999) // 1_000_000
        if self.deadlines[0][0] - self.grace > safe_end:
            return []
        # A rename from outside the root can still add a request to an old window.
        if any(i['action'] == 'rename' and not i['target'] and i['event']['qpc'] <= watermark
               for i in self.pending.values()):
            return []
        waiting, emitted = [], []
        while self.deadlines and self.deadlines[0][0] - self.grace <= safe_end:
            deadline, key = heapq.heappop(self.deadlines)
            items = self.windows[key]['items']
            process = items[0]['process']
            if (process is None or len(process['paths']) != 1
                    or not all(item['done'] for item in items)):
                waiting.append((deadline, key))
                continue
            process['early_deadline'] = deadline
            emitted.extend(self._finish_window(deadline, key))
        for entry in waiting:
            heapq.heappush(self.deadlines, entry)
        return emitted

    def _attach(self, item):
        if item.get('window') is not None or not item['action']:
            return
        event = item['event']
        if not (self._inside(event['payload'].get('FileName')) or self._inside(item.get('target'))):
            return
        index = _microseconds(parse_utc(event['timestamp_utc'])) // self.width
        process = item['process']
        key = (event['pid'], process['qpc'] if process else -1, index)
        end_us = (index + 1) * self.width
        # Ceil conversion ensures the deadline never precedes the UTC window end.
        end_qpc = self.anchor_qpc + ((end_us - self.anchor_us) * self.frequency + 999_999) // 1_000_000
        deadline = end_qpc + self.grace
        if key not in self.windows:
            self.windows[key] = dict(items=[], deadline=deadline, index=index)
            heapq.heappush(self.deadlines, (deadline, key))
        item['window'] = key
        item['attached_after_deadline'] = self.processing_qpc > deadline
        self.windows[key]['items'].append(item)

    def _process(self, event):
        pid, name, payload = event['pid'], event['event_name'], event['payload']
        if name == 'Process/Start':
            self.active[pid] = dict(start=event['timestamp_utc'], qpc=event['qpc'],
                                    basename=ntpath.basename(payload.get('ImageFileName', '')).lower(), paths=set())
        process = self.active.get(pid)
        if name == 'Image/Load' and process is not None:
            path = payload.get('FileName', '')
            if ntpath.basename(path).lower() == process['basename']:
                try:
                    process['paths'].add(windows_path(path))
                    if len(process['paths']) > 1 and event['qpc'] <= process.get('early_deadline', -1):
                        self.invalidate('Image identity changed after early window release')
                except ValueError:
                    pass
        if name == 'Process/Stop':
            self.active.pop(pid, None)
        irp = payload.get('IrpPtr')
        if not irp or not name.startswith('FileIO/'):
            return
        if name == 'FileIO/OperationEnd':
            item = self.pending.pop(irp, None)
            if item is not None:
                if item.get('closed'):
                    self.stats['completion_after_window_close'] += 1
                else:
                    item.update(done=True, status=payload.get('NtStatus'), extra=payload.get('ExtraInfo'))
                    if self.rapid is not None:
                        self.rapid.complete(item, event['qpc'])
                    if self.on_completed is not None and item['window'] is not None and item['status'] == 0:
                        errors = set()
                        row = self._normalize(item, errors)
                        if row and not errors and self._inside(row['path']):
                            self.on_completed(row, item['process']['qpc'], event['qpc'], event['received_qpc'])
            return
        if name == 'FileIO/RenamePath':
            item = self.pending.get(irp)
            if (item and item['action'] == 'rename' and event['pid'] == item['event']['pid']
                    and payload.get('FileObject') == item['event']['payload'].get('FileObject')):
                if item.get('closed'):
                    self.stats['rename_target_after_window_close'] += 1
                else:
                    item['target'] = payload.get('FileName')
                    self._attach(item)
            return
        previous = self.pending.pop(irp, None)
        if previous is not None:
            previous.update(done=True, status=None, ambiguous=True)
            self.stats['irp_collisions'] += 1
        if len(self.pending) >= self.max_pending:
            self.invalidate('IRP state capacity exceeded')
        item = dict(event=event, process=process, irp=irp, done=False, status=None, extra=None,
                    ambiguous=previous is not None, target=None, window=None,
                    action={'FileIO/Create': 'create', 'FileIO/Write': 'write',
                            'FileIO/Delete': 'delete', 'FileIO/Rename': 'rename'}.get(name))
        self.pending[irp] = item
        self.stats['peak_pending_irps'] = max(self.stats['peak_pending_irps'], len(self.pending))
        self._attach(item)

    def _normalize(self, item, errors):
        e, process, action = item['event'], item['process'], item['action']
        payload, status = e['payload'], item['status']
        if item['attached_after_deadline']:
            errors.add('request_observed_after_deadline')
        if not item['done']:
            errors.add('completion_missing_at_deadline')
        if item['ambiguous']:
            errors.add('ambiguous_irp')
            status = None
        if status == 0x103:
            errors.add('status_pending_is_not_final')
            status = None
        if item['done'] and status is None:
            errors.add('result_unknown')
        if action == 'create' and (status != 0 or item['extra'] != 2
                                   or payload.get('CreateOptions', 0) & 1
                                   or payload.get('FileAttributes', 0) & 0x10):
            return None
        if process is None or len(process['paths']) != 1:
            errors.add('process_or_image_unresolved')
            return None
        if action == 'rename' and item['target'] is None:
            errors.add('rename_target_missing')
            return None
        try:
            row = dict(timestamp_utc=e['timestamp_utc'], pid=e['pid'], process_start_utc=process['start'],
                       image_path=next(iter(process['paths'])), image_sha256=None, action=action,
                       path=windows_path(payload.get('FileName')),
                       target_path=windows_path(item['target']) if item['target'] else None,
                       source='etw_traceevent',
                       success=None if status is None else (int(status) & 0x80000000) == 0)
            FileEvent.from_dict(row)
            return row
        except ValueError:
            errors.add('invalid_event')
            return None

    def _close(self, watermark):
        result = []
        while self.deadlines and self.deadlines[0][0] <= watermark:
            deadline, key = heapq.heappop(self.deadlines)
            result.extend(self._finish_window(deadline, key))
        return result

    def _finish_window(self, deadline, key):
        window = self.windows.pop(key)
        events, reasons = [], set()
        for item in window['items']:
            normalized = self._normalize(item, reasons)
            if normalized is not None:
                events.append(normalized)
            # Retain pending IRP tombstones: a delayed completion must not confirm
            # a subsequent reused pointer. A new begin is conservatively ambiguous.
            item['closed'] = True
        events.sort(key=lambda event: event['timestamp_utc'])
        rows = [annotation(self.group, event) for event in events]
        features = extract(rows, self.window_seconds)
        if len(features) > 1:
            self.invalidate('One stream window produced multiple process windows')
        if not features and not reasons:
            return []  # only opens, failed creates or directory operations
        start = EPOCH + timedelta(microseconds=window['index'] * self.width)
        output = dict(window=features[0] if features else None, events=events,
                      quality=dict(eligible_for_model=bool(features) and not reasons, reasons=sorted(reasons)),
                      pid=key[0], process_start_qpc=key[1], window_start_utc=start.isoformat(),
                      deadline_qpc=deadline, emitted_qpc=self.now)
        self.stats['windows_emitted'] += 1
        self.stats['windows_ineligible'] += not output['quality']['eligible_for_model']
        return [output]


def annotation(group_id, event):
    return dict(group_id=group_id, process_instance=FileEvent.from_dict(event).process_instance,
                event=event, label='unlabeled', scenario='all_protected_activity',
                provenance='stream_parity_audit')
