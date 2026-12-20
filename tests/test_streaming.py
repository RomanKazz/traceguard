from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceguard.etl import convert
from traceguard.features import extract
from traceguard.streaming import FeatureStream, StreamInvalid, annotation
from traceguard.stream_replay import replay_group


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def raw(qpc, name, pid=7, **payload):
    return dict(qpc=qpc, timestamp_utc=(BASE + timedelta(milliseconds=qpc)).isoformat(),
                event_name=name, pid=pid, payload=payload)


def identity(pid=7, start=10):
    return [raw(start, 'Process/Start', pid, ImageFileName='app.exe'),
            raw(start + 10, 'Image/Load', pid, FileName='C:\\app.exe')]


def write(qpc=100, irp=1, path='C:\\Lab\\a', status=0, pid=7):
    return [raw(qpc, 'FileIO/Write', pid, IrpPtr=irp, FileName=path),
            raw(qpc + 10, 'FileIO/OperationEnd', pid, IrpPtr=irp, NtStatus=status)]


def stream(**kwargs):
    return FeatureStream('trial', 'C:\\Lab', 1000, 0, BASE.isoformat(), **kwargs)


def replay(rows, delay=lambda r: 10):
    subject = stream()
    output = []
    for arrival, _, row in sorted((r['qpc'] + delay(r), i, r) for i, r in enumerate(rows)):
        output.extend(subject.push(row, arrival))
    output.extend(subject.advance(max(subject.now, 10000)))
    return subject, output


class StreamingTests(unittest.TestCase):
    def test_completed_window_can_be_released_at_next_tick(self):
        subject = stream()
        for r in identity() + write():
            subject.push(r, r['qpc'] + 10)
        self.assertEqual(subject.advance(3999, early_complete=True), [])
        output = subject.advance(4100, early_complete=True)
        self.assertEqual(output[0]['emitted_qpc'], 4100)
        self.assertEqual(output[0]['deadline_qpc'], 2000)
        self.assertEqual(subject.advance(5100), [])

    def test_early_release_waits_for_write_crossing_boundary(self):
        subject = stream()
        for r in identity() + write(999):
            subject.push(r, r['qpc'] + 10)
        self.assertEqual(subject.advance(4001, early_complete=True), [])
        output = subject.advance(4100, early_complete=True)
        self.assertTrue(output[0]['quality']['eligible_for_model'])
        self.assertEqual(output[0]['events'], convert(identity() + write(999))[0])

    def test_pending_external_rename_can_still_join_completed_window(self):
        rows = identity() + write() + [
            raw(998, 'FileIO/Rename', IrpPtr=4, FileObject=7, FileName=r'C:\Temp\file'),
            raw(1050, 'FileIO/RenamePath', IrpPtr=4, FileObject=7, FileName=r'C:\Lab\file'),
            raw(1060, 'FileIO/OperationEnd', IrpPtr=4, NtStatus=0)]
        subject = stream()
        for r in rows:
            subject.push(r, r['qpc'] + 10)
        self.assertEqual(subject.advance(4010, early_complete=True), [])
        output = subject.advance(4100, early_complete=True)
        self.assertEqual(output[0]['events'], convert(rows)[0])

    def test_conflicting_image_revokes_early_output(self):
        subject = stream()
        for r in identity() + write() + [raw(1200, 'Image/Load', FileName=r'C:\Other\app.exe')]:
            subject.push(r, r['qpc'] + 10)
        self.assertTrue(subject.advance(4100, early_complete=True))
        with self.assertRaisesRegex(StreamInvalid, 'identity changed'):
            subject.advance(4400, early_complete=True)

    def test_normalization_and_features_equal_offline(self):
        rows = identity() + write() + write(200, path='C:\\Lab\\b', status=0xc0000022)
        _, result = replay(rows)
        expected, _ = convert(rows)
        self.assertEqual(result[0]['events'], expected)
        self.assertEqual(result[0]['window'], extract([annotation('trial', e) for e in expected])[0])
        self.assertTrue(result[0]['quality']['eligible_for_model'])

    def test_completion_arriving_before_request_is_reordered(self):
        rows = identity() + write()
        _, result = replay(rows, lambda r: 2000 if r['event_name'] == 'FileIO/Write' else 10)
        self.assertTrue(result[0]['events'][0]['success'])
        self.assertTrue(result[0]['quality']['eligible_for_model'])

    def test_silence_ticks_close_window_only_after_deadline_and_lateness(self):
        subject = stream()
        for r in identity() + write():
            self.assertEqual(subject.push(r, r['qpc'] + 10), [])
        self.assertEqual(subject.advance(4999), [])
        self.assertEqual(len(subject.advance(5000)), 1)
        self.assertEqual(subject.advance(6000), [])

    def test_late_raw_event_invalidates_prior_results(self):
        subject, result = replay(identity() + write())
        with self.assertRaises(StreamInvalid):
            subject.push(raw(300, 'FileIO/Write', IrpPtr=2, FileName='C:\\Lab\\b'), 10001)
        with self.assertRaises(StreamInvalid):
            subject.advance(11000)
        self.assertEqual(result[0]['events'][0]['path'], 'c:\\lab\\a')

    def test_missing_completion_is_never_scored(self):
        _, result = replay(identity() + write()[:1])
        self.assertIsNone(result[0]['events'][0]['success'])
        self.assertFalse(result[0]['quality']['eligible_for_model'])
        self.assertIn('completion_missing_at_deadline', result[0]['quality']['reasons'])

    def test_completion_after_deadline_does_not_rewrite_window(self):
        rows = identity() + write()[:1] + [raw(2200, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0)]
        subject, result = replay(rows)
        self.assertEqual(subject.stats['completion_after_window_close'], 1)
        self.assertIsNone(result[0]['events'][0]['success'])
        self.assertFalse(result[0]['quality']['eligible_for_model'])

    def test_image_evidence_after_deadline_cannot_be_used(self):
        rows = [identity()[0]] + write() + [raw(2200, 'Image/Load', FileName='C:\\app.exe')]
        _, result = replay(rows)
        self.assertIsNone(result[0]['window'])
        self.assertIn('process_or_image_unresolved', result[0]['quality']['reasons'])

    def test_pid_reuse_does_not_inherit_image(self):
        rows = identity() + write() + [raw(300, 'Process/Stop'), raw(400, 'Process/Start', ImageFileName='other.exe')] + write(500)
        _, result = replay(rows)
        self.assertEqual(sum(r['quality']['eligible_for_model'] for r in result), 1)
        self.assertEqual(sum(len(r['events']) for r in result), 1)

    def test_expired_irp_tombstone_prevents_misattribution(self):
        rows = identity() + write()[:1] + write(2200)
        _, result = replay(rows)
        self.assertEqual(len(result), 2)
        self.assertTrue(all(not r['quality']['eligible_for_model'] for r in result))
        self.assertIn('ambiguous_irp', result[1]['quality']['reasons'])

    def test_rename_and_confirmed_creation_match_offline(self):
        rows = identity() + [raw(100, 'FileIO/Create', IrpPtr=1, FileName='C:\\Lab\\a'),
            raw(110, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0, ExtraInfo=2),
            raw(200, 'FileIO/Rename', IrpPtr=2, FileObject=9, FileName='C:\\Lab\\a'),
            raw(205, 'FileIO/RenamePath', IrpPtr=2, FileObject=9, FileName='C:\\Lab\\b'),
            raw(210, 'FileIO/OperationEnd', IrpPtr=2, NtStatus=0)]
        _, result = replay(rows)
        self.assertEqual(result[0]['events'], convert(rows)[0])
        self.assertTrue(result[0]['quality']['eligible_for_model'])

    def test_rename_into_protected_tree_is_included(self):
        rows = identity() + [raw(200, 'FileIO/Rename', IrpPtr=2, FileObject=9, FileName='C:\\Other\\a'),
            raw(205, 'FileIO/RenamePath', IrpPtr=2, FileObject=9, FileName='C:\\Lab\\b'),
            raw(210, 'FileIO/OperationEnd', IrpPtr=2, NtStatus=0)]
        _, result = replay(rows)
        self.assertEqual(result[0]['events'][0]['target_path'], 'c:\\lab\\b')

    def test_open_is_not_creation_and_has_no_empty_model_window(self):
        rows = identity() + [raw(100, 'FileIO/Create', IrpPtr=1, FileName='C:\\Lab\\a'),
                            raw(110, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0, ExtraInfo=1)]
        self.assertEqual(replay(rows)[1], [])

    def test_half_open_utc_windows(self):
        _, result = replay(identity() + write(999) + write(1000, irp=2))
        self.assertEqual(len(result), 2)
        self.assertEqual([r['window']['features']['operation_count'] for r in result], [1, 1])

    def test_scope_boundary(self):
        self.assertEqual(replay(identity() + write(path='C:\\LabOther\\a'))[1], [])

    def test_clock_disagreement_invalidates_stream(self):
        subject = stream()
        row = identity()[0]
        row['timestamp_utc'] = BASE.isoformat()
        with self.assertRaises(StreamInvalid):
            subject.push(row, 20)

    def test_buffer_capacity_does_not_silently_drop_events(self):
        subject = stream(max_buffered=1)
        subject.push(identity()[0], 20)
        with self.assertRaises(StreamInvalid):
            subject.push(identity()[1], 30)

    def test_status_pending_is_not_final_success(self):
        _, result = replay(identity() + write(status=0x103))
        self.assertIsNone(result[0]['events'][0]['success'])
        self.assertFalse(result[0]['quality']['eligible_for_model'])

    def test_neutral_irp_collision_invalidates_write(self):
        rows = identity() + write()[:1] + [raw(105, 'FileIO/Read', IrpPtr=1), write()[1]]
        _, result = replay(rows)
        self.assertIn('ambiguous_irp', result[0]['quality']['reasons'])


class ReplayQualityGateTests(unittest.TestCase):
    def test_zero_grace_keeps_completed_operations(self):
        subject = stream(completion_grace_seconds=0)
        for row in identity() + write():
            subject.push(row, row['qpc'] + 10)
        result = subject.advance(4000)
        self.assertTrue(result[0]['quality']['eligible_for_model'])
        self.assertEqual(result[0]['deadline_qpc'], 1000)

    def test_zero_grace_rejects_completion_after_window_end(self):
        subject = stream(completion_grace_seconds=0)
        rows = identity() + write(999)
        output = []
        for row in rows:
            output.extend(subject.push(row, row['qpc'] + 10))
        output.extend(subject.advance(5000))
        self.assertFalse(output[0]['quality']['eligible_for_model'])
        self.assertIn('completion_missing_at_deadline', output[0]['quality']['reasons'])

    def test_invalid_grace_rejected(self):
        for value in (-1, True, 0.5):
            with self.assertRaises(ValueError):
                stream(completion_grace_seconds=value)

    def run_trial(self, rows, schedule=None):
        config = dict(protected_root='C:\\Lab', window_seconds=1, lateness_seconds=3,
                      completion_grace_seconds=1, tick_ms=100)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / 'edit').mkdir()
            (directory / 'edit/metadata.json').write_text(json.dumps(dict(qpc_frequency=1000)))
            (directory / 'decoder-summary.json').write_text(json.dumps(dict(events_lost=0)))
            (directory / 'decoded.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))
            def score(bundle, windows):
                return [dict(decision_function=0.25, is_anomaly=False) for _ in windows]
            with patch('traceguard.stream_replay.predict_windows', side_effect=score):
                if schedule is None:
                    return replay_group(directory, 'ordered_100ms', config, {})
                with patch('traceguard.stream_replay.arrivals', return_value=schedule):
                    return replay_group(directory, 'ordered_100ms', config, {})

    def test_quality_rejected_window_has_no_stream_prediction(self):
        result, windows, predictions = self.run_trial(identity() + write()[:1])
        self.assertEqual(result['model_scored_windows'], 0)
        self.assertEqual(predictions, [])
        self.assertFalse(windows[0]['quality']['eligible_for_model'])
        self.assertEqual(windows[0]['quality']['reasons'], ['completion_missing_at_deadline'])

    def test_terminal_late_event_revokes_already_emitted_prediction(self):
        rows = identity() + write() + write(200, irp=2)[:1]
        schedule = [(r['qpc'] + 10, i, r) for i, r in enumerate(rows[:-1])]
        schedule.append((10000, 4, rows[-1]))
        result, _, predictions = self.run_trial(rows, schedule)
        self.assertFalse(result['parity_passed'])
        self.assertIn('watermark', result['failure'])
        self.assertEqual(len(predictions), 1)
        self.assertTrue(predictions[0]['revoked'])
