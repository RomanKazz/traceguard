import unittest

from traceguard.timing_trials import first_warning


class FirstWarningTests(unittest.TestCase):
    actions = [dict(qpc_before=100, qpc_after=110), dict(qpc_before=200, qpc_after=210)]

    def test_normal_receipt_is_not_detection_latency(self):
        normal = dict(is_anomaly=False, receipt_qpc=105)
        self.assertIsNone(first_warning([normal], self.actions, 1000))
        result = first_warning([normal, dict(is_anomaly=True, receipt_qpc=211),
                                dict(is_anomaly=True, receipt_qpc=150)], self.actions, 1000)
        self.assertEqual(result, dict(elapsed_ms=50, actions_completed=1, before_last_action=True))

    def test_receipt_at_last_completion_is_late(self):
        result = first_warning([dict(is_anomaly=True, receipt_qpc=210)], self.actions, 1000)
        self.assertFalse(result['before_last_action'])
