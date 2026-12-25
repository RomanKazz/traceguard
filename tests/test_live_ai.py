from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceguard.live_ai import JsonlTail, LiveFrames, atomic_json, guest_script
from traceguard.streaming import StreamInvalid
from traceguard.live_ai_report import check_receipts, print_audit


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(qpc, name, **payload):
    return dict(qpc=qpc, received_qpc=qpc + 5, timestamp_utc=(BASE + timedelta(milliseconds=qpc)).isoformat(),
                event_name=name, pid=7, payload=payload)


def frame(sequence, tick, rows=None, kind='batch', lost=0):
    return dict(schema_version=1, sequence=sequence, emitted_qpc=tick,
                events=rows or [], kind=kind, failure=None, events_lost=lost)


class TransportTests(unittest.TestCase):
    def test_guest_script_uses_shared_home_and_quotes_project_name(self):
        project = Path.home() / "Projects" / "Lab's $copy"
        self.assertEqual(
            guest_script(project, "Demo-Context.ps1"),
            r"& '\\Mac\Home\Projects\Lab''s $copy\scripts\windows\Demo-Context.ps1'",
        )

    def test_guest_script_rejects_unshared_folder(self):
        with self.assertRaises(ValueError):
            guest_script(Path.home().parent, "Demo-Context.ps1")

    def test_disappearing_transport_invalidates_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'frames.jsonl'
            path.write_bytes(b'{}\n')
            tail = JsonlTail(path)
            self.assertEqual(tail.poll(), [{}])
            path.unlink()
            with self.assertRaises(StreamInvalid):
                tail.poll()

    def test_nonfinite_json_does_not_replace_valid_prediction(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'prediction.json'
            atomic_json(path, {'score': 0.1})
            with self.assertRaises(ValueError):
                atomic_json(path, {'score': float('nan')})
            self.assertEqual(json.loads(path.read_text()), {'score': 0.1})
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_partial_utf8_and_partial_json_are_buffered(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'frames.jsonl'
            tail = JsonlTail(path)
            self.assertEqual(tail.poll(), [])
            data = json.dumps(dict(text='привет'), ensure_ascii=False).encode('utf-8') + b'\n'
            # Split in the middle of the first multibyte character.
            boundary = data.index('п'.encode()) + 1
            path.write_bytes(data[:boundary])
            self.assertEqual(tail.poll(), [])
            with path.open('ab') as stream:
                stream.write(data[boundary:])
            self.assertEqual(tail.poll(), [dict(text='привет')])
            self.assertEqual(tail.poll(), [])

    def test_truncated_transport_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'frames.jsonl'
            path.write_text('{}\n')
            tail = JsonlTail(path)
            tail.poll()
            path.write_text('')
            with self.assertRaises(StreamInvalid):
                tail.poll()

    def test_prediction_published_as_complete_json(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'result.json'
            atomic_json(path, dict(prediction_id='1', is_anomaly=False))
            self.assertEqual(json.loads(path.read_text())['prediction_id'], '1')
            self.assertFalse(path.with_suffix('.tmp').exists())


class LiveFramesTests(unittest.TestCase):
    def setUp(self):
        self.consumer = LiveFrames('test', dict(qpc_frequency=1000, protected_root='C:\\Lab'))

    def records(self):
        return [event(10, 'Process/Start', ImageFileName='app.exe'),
                event(20, 'Image/Load', FileName='C:\\app.exe'),
                event(100, 'FileIO/Write', IrpPtr=1, FileName='C:\\Lab\\a'),
                event(110, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0)]

    def test_real_ticks_close_without_new_events(self):
        self.assertEqual(self.consumer.accept(frame(1, 200, self.records())), [])
        output = self.consumer.accept(frame(2, 5000))
        self.assertEqual(len(output), 1)
        self.assertTrue(output[0]['quality']['eligible_for_model'])
        self.assertEqual(output[0]['emitted_qpc'], 5000)
        self.assertEqual(output[0]['window']['metadata']['provenance'], ['live_etw_shared_folder'])
        self.consumer.accept(frame(3, 5100, kind='end'))
        self.assertTrue(self.consumer.ended)

    def test_sequence_gap_permanently_invalidates_transport(self):
        self.consumer.accept(frame(1, 200, self.records()))
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(3, 300))
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(2, 300))

    def test_etw_loss_invalidates_transport(self):
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(1, 200, lost=1))

    def test_future_callback_receipt_rejected(self):
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(1, 100, self.records()))

    def test_old_callback_cannot_follow_newer_heartbeat(self):
        self.consumer.accept(frame(1, 200))
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(2, 300, self.records()))

    def test_no_data_after_end(self):
        self.consumer.accept(frame(1, 100, kind='end'))
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(2, 200))


class ReceiptTests(unittest.TestCase):
    def test_partial_coverage_cannot_pass_either_command(self):
        report = dict(validation_passed=True, all_reference_windows_scored=False,
                      scored_windows=1, reference_windows=2, errors=[], scenarios=[])
        with patch('builtins.print'):
            for verbose in (False, True):
                self.assertEqual(print_audit(report, include_scenarios=verbose), 1)

    def test_duplicate_window_id_fails_even_with_one_receipt(self):
        errors = check_receipts([self.prediction], [self.receipt], [self.window, dict(self.window)],
                                dict(end_qpc=6000))
        self.assertIn('Predictions must cover exactly eligible windows with unique IDs', errors)

    def setUp(self):
        self.window = dict(window_id='1', quality=dict(eligible_for_model=True),
                           window=dict(metadata=dict(process_instance='7@test')),
                           emitted_qpc=5000, deadline_qpc=2000)
        self.prediction = dict(prediction_id='1', metadata=dict(process_instance='7@test'),
                               released_qpc=5000, deadline_qpc=2000, response='notification_only')
        self.receipt = dict(prediction_id='1', receipt_qpc=5100, prediction=dict(self.prediction))

    def errors(self, receipts=None):
        return check_receipts([self.prediction], [self.receipt] if receipts is None else receipts,
                              [self.window], dict(end_qpc=6000))

    def test_guest_receipt_proves_publication_before_capture_end(self):
        self.assertEqual(self.errors(), [])

    def test_unacknowledged_prediction_rejected(self):
        self.assertIn('Prediction lacks exactly one guest receipt', self.errors([]))

    def test_duplicate_receipt_rejected(self):
        self.assertIn('Prediction lacks exactly one guest receipt', self.errors([self.receipt, self.receipt]))

    def test_receipt_after_capture_cannot_be_called_live(self):
        self.receipt['receipt_qpc'] = 7000
        self.assertIn('Prediction receipt is outside live capture interval', self.errors())

    def test_tampered_release_time_rejected(self):
        self.prediction['released_qpc'] = 1000
        self.receipt['prediction'] = dict(self.prediction)
        self.assertIn('Prediction does not match its closed source window', self.errors())

    def test_rejected_window_cannot_be_scored(self):
        self.window['quality']['eligible_for_model'] = False
        self.assertIn('Predictions must cover exactly eligible windows with unique IDs', self.errors())
