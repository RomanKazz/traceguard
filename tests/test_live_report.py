import unittest

from traceguard.live_report import validate_scenario, paired_evidence


class LiveReportTests(unittest.TestCase):
    def setUp(self):
        self.ready = dict(ready_qpc=1, qpc_frequency=1000, protected_root='C:\\Live')
        self.meta = dict(scenario='paced32', label='controlled_live_probe', pid=7, count=32,
                         repetitions=1, qpc_frequency=1000, test_directory='C:\\Live\\Trial',
                         phase_start_qpc=10, phase_end_qpc=340, expected_sha256='a' * 64)
        self.records = [dict(event_name='Process/Start', pid=7, qpc=2, received_qpc=3, payload={})]
        self.writes, self.actions, self.verification = [], [], []
        for i in range(32):
            path = 'C:\\Live\\Trial\\f' + str(i)
            qpc = 11 + 10 * i
            self.actions.append(dict(path=path, qpc_before=qpc - 1, qpc_after=qpc + 1))
            self.verification.append(dict(path=path, sha256='a' * 64))
            self.records.extend([
                dict(event_name='FileIO/Write', pid=7, qpc=qpc, received_qpc=qpc + 2,
                     payload=dict(IrpPtr=1, FileName=path)),
                dict(event_name='FileIO/OperationEnd', pid=7, qpc=qpc + 1, received_qpc=qpc + 3,
                     payload=dict(IrpPtr=1, NtStatus=0))])
            self.writes.append(dict(pid=7, process_start_qpc=2, path=path, event_qpc=qpc,
                                    write_received_qpc=qpc + 2, completion_qpc=qpc + 1,
                                    completion_received_qpc=qpc + 3, status=0))
        self.notices = [dict(kind='confirmed_write_burst', alert_id='x', pid=7, process_start_qpc=2,
                             path=self.actions[3]['path'], trigger_event_qpc=41, completion_qpc=42,
                             completion_received_qpc=44, decision_qpc=45, watermark_qpc=42,
                             threshold=4, distinct_paths=4, window_seconds=10,
                             detector='rule_not_ml', response='notification_only'),
                        dict(kind='notification_published', alert_id='x', published_qpc=46)]

    def report(self):
        return validate_scenario(self.ready, self.records, self.writes, self.notices,
                                 self.meta, self.actions, self.verification)

    def test_valid_coverage_and_publication_latency(self):
        report = self.report()
        self.assertEqual(report['errors'], [])
        self.assertEqual(report['covered_actions'], 32)
        self.assertEqual(report['alerts'][0]['first_action_to_publication_ms'], 36)
        self.assertEqual(report['alerts'][0]['fixture_files_written_before_publication'], 4)

    def test_missing_observation_rejected(self):
        self.writes.pop()
        self.assertIn('Missing confirmed ETW writes for fixture actions', self.report()['errors'])

    def test_pid_reuse_inside_phase_rejected(self):
        self.records.append(dict(event_name='Process/Start', pid=7, qpc=100, received_qpc=101, payload={}))
        self.assertIn('Process lifecycle changed inside phase', self.report()['errors'])

    def test_wrong_completion_cannot_confirm_write(self):
        self.records[2]['payload']['IrpPtr'] = 2
        self.assertIn('Confirmed write lacks unambiguous paired raw evidence', self.report()['errors'])

    def test_unrelated_begin_invalidates_both_requests(self):
        self.records.insert(2, dict(event_name='FileIO/Read', pid=99, qpc=12, received_qpc=13,
                                   payload=dict(IrpPtr=1)))
        self.assertEqual(len(paired_evidence(self.records, {})), 31)
        self.assertTrue(self.report()['errors'])

    def test_pending_status_is_not_success(self):
        self.writes[0]['status'] = self.records[2]['payload']['NtStatus'] = 0x103
        self.assertIn('Unsuccessful write or invalid timing', self.report()['errors'])

    def test_notification_must_have_publication_evidence(self):
        self.notices.pop()
        self.assertIn('Notification publication evidence missing or duplicated', self.report()['errors'])

    def test_cannot_claim_early_detection_from_late_notice(self):
        self.notices[1]['published_qpc'] = 500
        report = self.report()
        self.assertFalse(report['alerts'][0]['published_before_phase_end'])
        self.assertEqual(report['alerts'][0]['fixture_files_written_before_publication'], 32)

    def test_hash_mismatch_rejected(self):
        self.verification[0]['sha256'] = 'b' * 64
        self.assertIn('Final file hashes/count do not match', self.report()['errors'])

    def test_guest_clock_mismatch_rejected(self):
        self.meta['qpc_frequency'] = 24_000_000
        with self.assertRaises(ValueError):
            self.report()
