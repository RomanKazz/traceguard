import unittest
from traceguard.lab_integrity import compare


class IntegrityTests(unittest.TestCase):
    def test_matching_apphost_does_not_hide_different_dll(self):
        reference = {r: dict(path='C:\\lab\\' + name, sha256='a'*64) for r, name in
                     [('process_executable', 'app.exe'), ('managed_assembly', 'app.dll')]}
        samples = [dict(**v, role=k, status='disk_sample_stable') for k, v in reference.items()]
        self.assertEqual(compare(reference, samples, []), 'match')
        self.assertEqual(compare(reference, samples, ['PID mismatch']), 'inconclusive')
        self.assertEqual(compare(reference, samples[:1], []), 'inconclusive')
        samples[1]['sha256'] = 'b'*64
        self.assertEqual(compare(reference, samples, []), 'mismatch')
