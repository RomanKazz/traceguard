import unittest

from test_live_ai import event, frame
from traceguard.live_ai import LiveFrames
from traceguard.live_ai_report import check_warnings
from traceguard.rapid_report import metrics
from traceguard.streaming import StreamInvalid


def start(tick=10):
    return [event(tick, 'Process/Start', ImageFileName='tool.exe'),
            event(tick+1, 'Image/Load', FileName=r'C:\tool.exe')]


def change(t, index, *, overwrite=3, obj=42, target='.new', result=0, size=1):
    path = r'C:\Lab\doc%d.txt' % index
    fields = dict(IrpPtr=1, FileName=path, FileObject=42)
    return [event(t, 'FileIO/Create', **fields),
            event(t+1, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0, ExtraInfo=overwrite),
            event(t+2, 'FileIO/Write', IrpPtr=1, FileName=path, FileObject=obj),
            event(t+3, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=0, ExtraInfo=size),
            event(t+4, 'FileIO/Rename', **fields),
            event(t+5, 'FileIO/RenamePath', IrpPtr=1, FileObject=42, FileName=path+target),
            event(t+6, 'FileIO/OperationEnd', IrpPtr=1, NtStatus=result)]


def stream():
    return LiveFrames('audit', dict(qpc_frequency=1000, protected_root=r'C:\Lab'), early_complete=True, rapid=True)


class RapidTests(unittest.TestCase):
    def setUp(self):
        self.consumer = stream()
        self.three = start() + change(100, 1) + change(200, 2) + change(300, 3)

    def finish(self, events):
        self.consumer.accept(frame(1, 800, events + [event(750, 'Process/Stop')]))
        return self.consumer.new_warnings

    def test_only_confirmed_fourth_change_emits_one_warning(self):
        fourth = change(400, 4)
        self.consumer.accept(frame(1, 410, self.three + fourth[:-1]))
        self.assertFalse(self.consumer.new_warnings)
        self.consumer.accept(frame(2, 600, fourth[-1:] + change(500, 5)))
        self.assertEqual(len(self.consumer.new_warnings), 1)
        warning = self.consumer.new_warnings[0]
        self.assertEqual((warning['sequence'], warning['frame_qpc']), (2, 600))
        self.assertEqual(len(warning['evidence']), 4)
        self.consumer.accept(frame(3, 5000))
        self.assertEqual(self.consumer.new_warnings, [])

    def test_incomplete_or_unrelated_changes_are_not_counted(self):
        for kwargs in [dict(overwrite=2), dict(result=0x103), dict(result=-1), dict(obj=99),
                       dict(target='.format.TXT'), dict(size=0)]:
            with self.subTest(kwargs=kwargs):
                self.consumer = stream()
                self.assertFalse(self.finish(self.three + change(400, 4, **kwargs)))

    def test_pid_reuse_breaks_evidence(self):
        self.assertFalse(self.finish(self.three + [event(330, 'Process/Stop')] + start(350) + change(400, 4)))

    def test_duplicate_path_does_not_count_twice(self):
        self.assertFalse(self.finish(self.three + change(400, 2)))

    def test_completed_changes_expire(self):
        rows = self.three + change(2110, 4) + [event(2200, 'Process/Stop')]
        self.consumer.accept(frame(1, 2300, rows))
        self.assertFalse(self.consumer.new_warnings)

    def test_inversion_revokes_ordered_mode(self):
        self.consumer.accept(frame(1, 400, self.three))
        late = event(250, 'Process/Stop')
        late['received_qpc'] = 450
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(2, 500, [late]))
        with self.assertRaises(StreamInvalid):
            self.consumer.accept(frame(3, 600))

    def test_priority_uses_confirmed_event_span_not_transport_delay(self):
        for fourth, expected in ((599, 'review'), (600, 'urgent')):
            with self.subTest(fourth=fourth):
                consumer = LiveFrames('audit', dict(qpc_frequency=1000, protected_root=r'C:\Lab'),
                                      early_complete=True, rapid=True, prioritize=True)
                consumer.accept(frame(1, 1500, self.three + change(fourth, 4) + [event(750, 'Process/Stop')]))
                self.assertEqual(consumer.new_warnings[0]['priority'], expected)

    def test_default_does_not_publish_provisional_warnings(self):
        consumer = LiveFrames('audit', dict(qpc_frequency=1000, protected_root=r'C:\Lab'))
        consumer.accept(frame(1, 900, self.three + change(500, 4) + [event(750, 'Process/Stop')]))
        self.assertFalse(consumer.new_warnings)

    def test_receipt_must_be_unique_and_follow_evidence(self):
        signals = self.finish(self.three + change(400, 4))
        receipt = dict(warning=signals[0], receipt_qpc=810)
        meta = dict(warnings_received=1, end_qpc=1000)
        check_warnings(signals, [receipt], meta, dict(warnings=1))
        for rows in [[], [receipt, receipt], [dict(receipt, receipt_qpc=799)],
                     [dict(receipt, receipt_qpc=1001)], [dict(receipt, warning=dict(signals[0], pid=8))]]:
            with self.assertRaises(ValueError):
                check_warnings(signals, rows, meta, dict(warnings=1))

    def test_no_alarm_is_not_a_zero_millisecond_detection(self):
        row = dict(simulation=True, scenario='simulation-paced', timely=False, combined=False,
                   v2=False, rule=False, first_ms=None)
        result = metrics([row, dict(row, simulation=False, rule=True, combined=True)])
        self.assertIsNone(result['paced_median_ms'])
        self.assertEqual(result['false_alarms']['combined'], 1)
