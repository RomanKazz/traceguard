import unittest
from traceguard.identity_evidence import check_evidence


class IdentityEvidenceTests(unittest.TestCase):
    def setUp(self):
        exe, dll = 'C:\\lab\\app.exe', 'C:\\lab\\app.dll'
        def sample(role, path, origin):
            return dict(role=role, path=path, path_origin=origin, qpc_before=30, qpc_after=40,
                        status='disk_sample_stable', sha256='a'*64, second_sha256='a'*64,
                        length_before=100, length_after=100, open_sharing='read_only_no_write_or_delete')
        self.evidence = dict(schema_version=1, source='controlled_parent_process_handle', status='observation_complete',
            trust_decision='none', same_process_alive_after_measurement=True, pid=7, launch_before_qpc=10,
            observation_before_qpc=25, observation_after_qpc=45, gate_release_qpc=50, qpc_frequency=1000,
            process_start_utc='2026-01-01T00:00:00Z', image_path=exe,
            measurements=[sample('process_executable', exe, 'process_handle_MainModule'),
                          sample('managed_assembly', dll, 'child_declared_not_loader_verified'),
                          dict(role='missing_file_control', status='measurement_failed', sha256=None, error='FileNotFoundException')])
        self.metadata = dict(pid=7, phase_start_qpc=60, phase_end_qpc=70, qpc_frequency=1000, image_path=exe, generator_sha256='a'*64)
        self.ready = dict(pid=7, image_path=exe, declared_assembly_path=dll, process_start_utc='2026-01-01T00:00:00Z')
        self.launcher = dict(pid=7, exit_code=0, probe_result=0, observed_exit_qpc=90)
        self.records = [dict(pid=7,event_name='Process/Start',qpc=20), dict(pid=7,event_name='Process/Stop',qpc=80)]

    def check(self): return check_evidence(self.evidence,self.metadata,self.ready,self.launcher,self.records)

    def test_complete_observation_validates_without_trust(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.evidence['trust_decision'], 'none')

    def test_pid_mismatch_rejected(self):
        self.ready['pid'] = 8
        self.assertIn('PID mismatch', self.check())

    def test_reused_pid_rejected(self):
        self.records.append(dict(pid=7,event_name='Process/Start',qpc=55))
        self.assertTrue(any('lifetime' in s for s in self.check()))

    def test_process_exited_during_measurement_rejected(self):
        self.records[1]['qpc'] = 35
        self.assertTrue(any('lifetime' in s for s in self.check()))

    def test_measurement_after_phase_rejected(self):
        self.evidence['observation_after_qpc'] = 65
        self.assertTrue(any('ordering' in s for s in self.check()))

    def test_different_handle_start_time_rejected(self):
        self.ready['process_start_utc'] = '2026-01-01T00:00:01Z'
        self.assertTrue(any('start times' in s for s in self.check()))

    def test_changed_file_or_failed_measurement_rejected(self):
        self.evidence['measurements'][0]['second_sha256'] = 'b'*64
        self.assertTrue(any('unstable' in s for s in self.check()))
        self.evidence['measurements'][0]['status'] = 'measurement_failed'
        self.assertTrue(self.check())

    def test_hash_of_wrong_path_rejected(self):
        self.evidence['measurements'][0]['path'] = 'C:\\other.exe'
        self.assertTrue(any('process path' in s for s in self.check()))

    def test_assembly_cannot_claim_loader_verification(self):
        self.evidence['measurements'][1]['path_origin'] = 'loader_verified'
        self.assertTrue(any('declaration' in s for s in self.check()))

    def test_changed_assembly_rejected(self):
        self.metadata['generator_sha256'] = 'b'*64
        self.assertTrue(any('generator hash' in s for s in self.check()))

    def test_missing_file_cannot_have_successful_hash(self):
        self.evidence['measurements'][2]['sha256'] = 'a'*64
        self.assertTrue(any('Missing-file' in s for s in self.check()))

    def test_unknown_frequency_or_missing_role_rejected(self):
        self.evidence['qpc_frequency'] = 0
        self.assertTrue(any('frequency' in s for s in self.check()))
        self.evidence['measurements'].pop()
        self.assertTrue(any('roles' in s for s in self.check()))

    def test_missing_process_evidence_rejected(self):
        self.records = []
        self.assertTrue(any('lifetime' in s for s in self.check()))
