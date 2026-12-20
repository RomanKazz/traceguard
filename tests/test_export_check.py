from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from traceguard.export_check import verified, decide
from traceguard.quality_report import check_coverage, decisions, summarize


class ExportTests(unittest.TestCase):
    def setUp(self):
        root = 'c:\\traceguardlab\\protected\\sequence-' + 'b'*32
        image = r'c:\traceguardlab\sequenceworkloads\traceguard.sequenceworkloads.exe'
        path = root+'\\document-001.txt'
        self.window = dict(pid=77, process_start_qpc=200, emitted_qpc=900,
                           window=dict(metadata=dict(group_id='session')),
                           events=[dict(pid=77, image_path=image, action='rename', path=path,
                                        target_path=path+'.md', success=True)])
        self.evidence = dict(stable=True, exact_set=True, checked_qpc=800, actual=['a'*64]*32,
                             spec=dict(pid=77, supervisor=90, run='session', issued=120, image=image, root=root,
                                       count=32, suffix='.md', expected='a'*64,
                                       binary='b'*64, assembly='c'*64))

    def test_complete_match(self):
        self.assertTrue(verified(self.window, self.evidence))

    def test_failed_or_late_proof_keeps_original_alert(self):
        for evidence in (None, {}, dict(self.evidence, checked_qpc=901),
                         dict(self.evidence, actual=['a'*64]*31),
                         dict(self.evidence, actual=['a'*64]*31+['b'*64]),
                         dict(self.evidence, stable=False), dict(self.evidence, exact_set=False)):
            self.assertFalse(verified(self.window, evidence))

    def test_process_binding_and_scope(self):
        for key, value in [('issued',201), ('run','other'), ('root',r'c:\temp'), ('pid',78),
                           ('binary',None), ('image','other.exe'), ('suffix','.txt'),
                           ('supervisor',77), ('supervisor',True), ('issued',1.5)]:
            proof = deepcopy(self.evidence)
            proof['spec'][key] = value
            self.assertFalse(verified(self.window, proof), key)
        for key, value in [('action','delete'), ('success',None), ('target_path',r'c:\bad'),
                           ('path',r'c:\bad'), ('pid',7), ('image_path','other.exe')]:
            item = deepcopy(self.window)
            item['events'].append(dict(item['events'][0], **{key:value}))
            self.assertFalse(verified(item, self.evidence), key)

    def test_bad_json_and_missing_proof_cannot_cancel_detection(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            self.assertEqual(decide(self.window, .5, .01, directory)['checked'], 1)
            (directory/'verified-77.json').write_text('[')
            self.assertEqual(decide(self.window, .9, .01, directory)['checked'], 1)
            self.assertEqual(decide(self.window, .3, .97, directory)['checked'], 0)

    def test_confirming_later_windows_cannot_erase_an_earlier_alarm(self):
        def ack(t, confirmed):
            return dict(receipt_qpc=t,prediction=dict(comparison=dict(forest=.8),
                        quality=dict(checked=0 if confirmed else 1, refit=.4,
                                     disposition='verified_export' if confirmed else 'alert')))
        m = decisions([ack(30, False),ack(50, True)], 10, 50, 1000)
        self.assertEqual(m['verified'],1)
        self.assertTrue(m['alerts']['checked'])
        self.assertEqual(m['latency_ms']['checked'],20)
        self.assertNotIn('refit', m['timely'])
        self.assertFalse(decisions([ack(50,False)],10,50,1000)['timely'])

    def test_require_named_outputs_and_all_writes(self):
        events = []
        for i in range(32):
            path = 'root\\example-%03d.txt' % i
            for action in ['create','write','write','rename']:
                events.append(dict(action=action, path=path, success=True,
                                   target_path=path+'.md' if action == 'rename' else None))
        check_coverage('independent','root',events)
        for mutated in [events[1:], events+[events[1]], events[:-1]+[events[3]],
                        events[:-1]+[dict(events[-1], target_path='other')]]:
            with self.assertRaises(ValueError):
                check_coverage('independent','root',mutated)

    def test_fewer_alarms_insufficient_if_detection_late_or_lost(self):
        plan = dict(methods=['forest','checked'], negative=['export'], positive=['O','mismatch'])
        row = dict(modes={k:dict(saved=0) for k in 'OFQ'}, cases={
            'export':dict(alerts=dict(forest=True,checked=False)),
            'O':dict(alerts=dict(forest=True,checked=True),timely=['forest']),
            'mismatch':dict(alerts=dict(forest=True,checked=True))})
        self.assertFalse(summarize(plan,[row])['primary'])
        row['cases']['O']['timely'].append('checked')
        self.assertTrue(summarize(plan,[row])['primary'])
        row['cases']['mismatch']['alerts']['checked'] = False
        self.assertFalse(summarize(plan,[row])['primary'])
