import unittest
from traceguard.benchmark_report import operation_ms


class BenchmarkTimingTests(unittest.TestCase):
    def test_deliberate_sleep_is_excluded(self):
        actions = [dict(qpc_before=0, qpc_after=10), dict(qpc_before=210, qpc_after=230)]
        self.assertEqual(operation_ms(actions, 0, 430, 1000), 30)

    def test_overlapping_sequential_actions_rejected(self):
        actions = [dict(qpc_before=0, qpc_after=20), dict(qpc_before=10, qpc_after=30)]
        with self.assertRaises(ValueError):
            operation_ms(actions, 0, 40, 1000)

    def test_outside_phase_and_bad_clock_rejected(self):
        with self.assertRaises(ValueError):
            operation_ms([dict(qpc_before=1, qpc_after=20)], 0, 10, 1000)
        with self.assertRaises(ValueError):
            operation_ms([dict(qpc_before=1, qpc_after=2)], 0, 10, 0)
