import unittest
from traceguard.context_policy import ContextPolicy
from traceguard.model import FileEvent
from test_features import row


class ContextPolicyTests(unittest.TestCase):
    def policy(self, actions=None):
        return ContextPolicy.from_dict(dict(schema_version=1, protected_roots=['C:\\data'], grants=[dict(
            image_sha256='a'*64, root='C:\\data\\documents', actions=actions or ['write','rename'])]))

    def event(self, path='C:\\data\\documents\\a.txt', digest='a'*64, **kwargs):
        raw = row(path=path, **kwargs)['event']
        raw['image_sha256'] = digest
        return FileEvent.from_dict(raw)

    def test_allowed_application_is_scoped_to_directory(self):
        self.assertEqual(self.policy().assess(self.event())['authorization'], 'allowed')
        self.assertEqual(self.policy().assess(self.event(path='C:\\data\\finance\\a.txt'))['authorization'], 'denied')

    def test_sibling_prefix_is_not_same_directory(self):
        result = self.policy().assess(self.event(path='C:\\data\\documents-old\\a.txt'))
        self.assertEqual(result['authorization'], 'denied')

    def test_missing_identity_is_unknown_not_denied_or_trusted(self):
        result = self.policy().assess(self.event(digest=None))
        self.assertEqual(result['authorization'], 'unknown_identity')
        self.assertEqual(result['disposition'], 'identity_required')

    def test_same_name_with_unlisted_hash_is_denied(self):
        result = self.policy().assess(self.event(digest='b'*64))
        self.assertEqual(result['disposition'], 'unauthorized_change')

    def test_grant_cannot_suppress_suspicious_behavior(self):
        result = self.policy().assess(self.event(), behavior_alert=True)
        self.assertEqual(result['authorization'], 'allowed')
        self.assertEqual(result['disposition'], 'authorized_behavior_review')
        self.assertTrue(result['behavior_alert'])

    def test_unknown_identity_retains_behavior(self):
        self.assertEqual(self.policy().assess(self.event(digest=None), True)['disposition'], 'identity_and_behavior_review')

    def test_operation_permissions_are_separate(self):
        result = self.policy(['write']).assess(self.event(action='delete'))
        self.assertEqual(result['authorization'], 'denied')

    def test_rename_requires_both_protected_paths(self):
        result = self.policy().assess(self.event(action='rename', target='C:\\data\\finance\\a.txt'))
        self.assertEqual(result['authorization'], 'denied')
        self.assertEqual(result['denied_paths'], ['c:\\data\\finance\\a.txt'])

    def test_move_into_scope_checks_target(self):
        result = self.policy().assess(self.event(path='C:\\outside\\a.txt', action='rename', target='C:\\data\\finance\\a.txt'))
        self.assertEqual(result['authorization'], 'denied')

    def test_move_out_of_scope_checks_source(self):
        result = self.policy().assess(self.event(path='C:\\data\\finance\\a.txt', action='rename', target='C:\\outside\\a.txt'))
        self.assertEqual(result['authorization'], 'denied')

    def test_failed_and_unknown_results_not_claimed_as_successful_change(self):
        self.assertEqual(self.policy().assess(self.event(success=False))['disposition'], 'failed_operation')
        result = self.policy().assess(self.event(success=None, digest='b'*64), True)
        self.assertEqual(result['authorization'], 'denied')
        self.assertEqual(result['disposition'], 'operation_result_unknown')

    def test_path_case_and_dot_segments_normalized(self):
        self.assertEqual(self.policy().assess(self.event(path='c:\\DATA\\documents\\sub\\..\\a.txt'))['authorization'], 'allowed')

    def test_outside_protected_scope(self):
        self.assertEqual(self.policy().assess(self.event(path='C:\\elsewhere\\a.txt'))['disposition'], 'out_of_scope')

    def test_invalid_grants_rejected(self):
        for grant in (dict(image_sha256='app.exe', root='C:\\data', actions=['write']),
                      dict(image_sha256='a'*64, root='C:\\outside', actions=['write']),
                      dict(image_sha256='a'*64, root='C:\\data', actions=['execute'])):
            with self.assertRaises(ValueError):
                ContextPolicy.from_dict(dict(schema_version=1, protected_roots=['C:\\data'], grants=[grant]))
