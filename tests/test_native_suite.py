import json
from pathlib import Path
import tempfile
import unittest
from traceguard.native_suite import evaluate
from traceguard.dataset import catalog, check_group
from test_etl import event

class NativeSuiteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.meta=dict(source='windows_native_utilities',label='benign',test_directory='C:\\Lab',runs=[])
        self.rows=[];self.checks=[]
        for pid,scenario in enumerate(('robocopy_copy','tar_create','tar_extract'),10):
            image='C:\\tools\\'+('robocopy.exe' if pid==10 else 'tar.exe')
            output='C:\\Lab\\'+scenario+'.bin'
            self.meta['runs'].append(dict(scenario=scenario,pid=pid,image_path=image,qpc_before=1,qpc_after=9,
                                         exit_code=1 if pid==10 else 0,expected_paths=[output]))
            self.rows += [event(2,'Process/Start',pid,ImageFileName=image.split('\\')[-1]),
                          event(3,'Image/Load',pid,FileName=image),
                          event(4,'FileIO/Create',pid,IrpPtr=pid,FileName=output),
                          event(5,'FileIO/OperationEnd',pid,IrpPtr=pid,NtStatus=0,ExtraInfo=2),
                          event(6,'Process/Stop',pid)]
            if pid!=11:self.checks.append(dict(scenario=scenario,target=output,source_sha256='a'*64,target_sha256='a'*64,equal=True))
        self.save()
    def save(self):
        for name,obj in [('native-metadata.json',self.meta),('native-verification.json',self.checks),('decoder-summary.json',{'events_lost':0})]:
            (self.root/name).write_text(json.dumps(obj))
        (self.root/'decoded.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in self.rows))
    def test_native_success_and_robocopy_one(self):
        self.assertEqual(evaluate(self.root)['failures'],[])
        manifest=json.loads((self.root/'dataset-manifest.json').read_text())
        self.assertEqual(manifest['source'],'windows_native_utilities')
        self.assertEqual(manifest['events'],3)
    def test_holdout_audit_does_not_publish_training_manifest(self):
        self.assertEqual(evaluate(self.root, export_dataset=False)['failures'], [])
        self.assertTrue((self.root/'native-audit.json').exists())
        self.assertFalse((self.root/'dataset-manifest.json').exists())
        self.assertFalse((self.root/'labeled-events.jsonl').exists())
    def test_reserved_data_cannot_enter_catalog(self):
        self.meta['usage'] = 'held_out_live_audit_no_training'
        self.save()
        with self.assertRaises(ValueError):
            evaluate(self.root)
        with self.assertRaises(ValueError):
            check_group(self.root)
        reserved = self.root/'reserved'
        reserved.mkdir()
        (reserved/'native-metadata.json').write_text(json.dumps(self.meta))
        result = catalog(self.root)
        self.assertEqual(result['total_groups'], 0)
        self.assertEqual(result['excluded'][0]['group_id'], 'reserved')
    def test_robocopy_eight_rejected(self):
        self.meta['runs'][0]['exit_code']=8;self.save()
        self.assertIn('robocopy_copy: command failed',evaluate(self.root)['failures'])
    def test_content_mismatch_rejected(self):
        self.checks[0]['target_sha256']='b'*64;self.save()
        self.assertTrue(evaluate(self.root)['failures'])
    def test_ambiguous_pid_lifetime_rejected(self):
        self.rows.append(event(7,'Process/Start',10,ImageFileName='robocopy.exe'));self.save()
        self.assertIn('robocopy_copy: ambiguous process lifetime',evaluate(self.root)['failures'])

    def test_new_utilities_declare_each_output_before_capture(self):
        from traceguard.native_suite import additional_outputs
        meta = dict(test_directory='C:\\Lab',file_count=2)
        self.assertEqual(additional_outputs(meta, 'xcopy'),
                         {'c:\\lab\\copy\\sample-00.bin', 'c:\\lab\\copy\\sample-01.bin'})
        self.assertEqual(additional_outputs(meta, 'expand'), {'c:\\lab\\restored.bin'})

    def test_publish_requires_actual_write_on_active_source(self):
        from traceguard.native_suite import published_outputs
        write = dict(path='temp', action='write', success=True)
        rename = dict(path='temp', target_path='result', action='rename', success=True)
        self.assertIn('result', published_outputs([write, rename]))
        self.assertNotIn('result', published_outputs([rename, write]))
        self.assertNotIn('result', published_outputs([write, dict(write, action='delete'), rename]))
        self.assertNotIn('result', published_outputs([write, dict(rename, success=None)]))
