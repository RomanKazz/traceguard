import unittest
from traceguard.model import parse_utc
from traceguard.probe import normalize, compare

class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.meta = dict(started_utc='2026-01-01T00:00:01Z', finished_utc='2026-01-01T00:00:03Z',
                         process_start_utc='2026-01-01T00:00:00Z', pid=42,
                         test_directory='C:\\Lab', image_path='C:\\test.exe', image_sha256='a'*64)
        self.event = dict(timestamp_utc='2026-01-01T00:00:02.1234567Z', pid=42,
                          event_name='FileIO/Write', payload={'FileName':'C:\\Lab\\a.txt'})
    def test_dotnet_precision(self):
        self.assertEqual(parse_utc(self.event['timestamp_utc']).microsecond, 123456)
    def test_bounded_identity_and_directory(self):
        self.assertEqual(len(list(normalize([self.event], self.meta))), 1)
        self.assertEqual(list(normalize([dict(self.event, pid=43)], self.meta)), [])
        self.assertEqual(list(normalize([dict(self.event, payload={'FileName':'C:\\LabOther\\a.txt'})], self.meta)), [])
    def test_pid_restart_invalidates_metadata(self):
        restart = dict(self.event, event_name='Process/Start')
        self.assertEqual(list(normalize([restart, self.event], self.meta)), [])
    def test_rename_not_invented(self):
        self.assertEqual(list(normalize([dict(self.event, event_name='FileIO/Rename')], self.meta)), [])
    def test_clock_mismatch_is_reported(self):
        events = list(normalize([self.event], self.meta))
        report = compare(events, [dict(action='create_and_write',path='C:\\Lab\\a.txt',
                                      before_utc='2026-01-01T00:00:02Z', after_utc='2026-01-01T00:00:02.12Z')])
        self.assertEqual(report[0]['matches_by_path'], 1)
        self.assertEqual(report[0]['matches_in_action_interval'], 0)
        self.assertEqual(report[0]['offsets_from_action_end_ms'], [3.456])
