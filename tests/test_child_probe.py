import unittest
from traceguard.child_probe import validate

class ChildProbeTests(unittest.TestCase):
    def setUp(self):
        self.meta = {'pid': 7, 'qpc_frequency': 1000}
        self.work = [{'action': 'write', 'path': 'C:\\Lab\\a.txt', 'qpc_before': 110, 'qpc_after': 130}]
        self.clocks = [{'qpc_before': 120, 'qpc_after': 120, 'utc': '2026-01-01T00:00:00Z'}]
        self.events = [dict(pid=7, qpc=100, event_name='Process/Start'),
                       dict(pid=7, qpc=120, event_name='FileIO/Write',
                            timestamp_utc='2026-01-01T00:00:00Z', payload={'FileName':'C:\\Lab\\a.txt'}),
                       dict(pid=7, qpc=140, event_name='Process/Stop')]
    def test_lifecycle_and_qpc(self):
        report = validate(self.events, self.meta, self.work, self.clocks)
        self.assertTrue(report['lifecycle_brackets_workload'])
        self.assertEqual(report['matched_actions'], 1)
        self.assertEqual(report['etw_utc_minus_precise_utc_ms'], [0])
    def test_same_path_wrong_process_is_rejected(self):
        self.events[1]['pid'] = 8
        self.assertEqual(validate(self.events,self.meta,self.work,self.clocks)['matched_actions'], 0)
    def test_pid_reuse_is_not_one_lifecycle(self):
        self.events.append(dict(pid=7,qpc=150,event_name='Process/Start'))
        self.assertFalse(validate(self.events,self.meta,self.work,self.clocks)['lifecycle_brackets_workload'])
    def test_outside_qpc_interval_is_rejected(self):
        self.events[1]['qpc'] = 131
        self.assertEqual(validate(self.events,self.meta,self.work,self.clocks)['matched_actions'], 0)
