from copy import deepcopy
import unittest

from traceguard.live_ai import fixture_identity
from traceguard.supervised import audit_child, count_files, ORIGINAL, CHANGED


class SupervisorChecks(unittest.TestCase):
    def setUp(self):
        root = 'c:\\traceguardlab\\protected\\simulation-' + 'a'*32
        self.run = dict(pid=77, root=root, supervisor=9, mode='F', frequency=1000, launched=100,
                        exited=800, requested=600, exit_code=-1, decision='1', hashes=[])
        self.items = []
        for i in range(32):
            path = root+'\\fixture-%03d.txt' % i
            e = dict(pid=77, action='write', success=True, path=path, target_path=None,
                     image_path=r'c:\traceguardlab\simulation\traceguard.simulation.exe')
            self.items.append(e)
            if i < 10:
                self.items += [dict(e), dict(e, action='rename', target_path=path+'.simulated')]
            self.run['hashes'].append(dict(index=i, original=i>=10, sha256=ORIGINAL if i>=10 else CHANGED))
        self.w = dict(window_id='1', pid=77, events=self.items, process_start_qpc=120)
        self.raw = [dict(pid=77, event_name='Process/'+kind, qpc=t, payload=dict(ParentID=9))
                    for kind,t in [('Start',120),('Stop',700)]]
        self.ack = dict(prediction_id='1', receipt_qpc=590, prediction=dict(comparison=dict(forest=.77)))

    def test_only_one_fixture_is_eligible(self):
        self.assertEqual(fixture_identity(self.w)['pid'], 77)
        self.assertIsNone(fixture_identity(dict(self.w, events=[])))
        for key, value in [('pid', 88), ('path', r'c:\elsewhere\file'),
                           ('target_path', r'c:\other\file'), ('image_path', 'other.exe')]:
            w = deepcopy(self.w)
            w['events'][-1][key] = value
            self.assertIsNone(fixture_identity(w))

    def test_file_validation_includes_content_and_name(self):
        self.assertEqual(count_files(self.run, self.items), (22, 0))
        self.run['hashes'][-1]['sha256'] = CHANGED
        self.assertEqual(count_files(self.run, self.items), (21, 1))
        self.run['hashes'].pop()
        with self.assertRaises(ValueError):
            count_files(self.run, self.items)

    def test_must_match_parent_decision_and_timing(self):
        def check():
            return audit_child(self.run, self.raw, [self.w], [self.ack], 9, 1000)
        self.assertEqual(check()['receipt_to_stop_ms'], 110)
        self.ack['receipt_qpc'] = 601
        with self.assertRaises(ValueError):
            check()
        self.ack['receipt_qpc'] = 590
        self.raw[0]['payload']['ParentID'] = 12
        with self.assertRaises(ValueError):
            check()
        self.raw[0]['payload']['ParentID'] = 9
        self.ack['prediction']['comparison']['forest'] = .49
        with self.assertRaises(ValueError):
            check()
