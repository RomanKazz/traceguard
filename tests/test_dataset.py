import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from traceguard.dataset import check_group, catalog
from traceguard.model import FileEvent

class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.group=self.root/'run-a';self.group.mkdir()
        event=dict(timestamp_utc='2026-01-01T00:00:01Z',process_start_utc='2026-01-01T00:00:00Z',
                   pid=7,image_path='C:\\app.exe',image_sha256=None,action='write',path='C:\\file.txt',
                   target_path=None,source='etw',success=True)
        self.row=dict(group_id='run-a',label='benign',scenario='edit',event=event,
                      process_instance=FileEvent.from_dict(event).process_instance)
        self.report=dict(group_id='run-a',failures=[],decoder={'events_lost':0},
                         scenarios=[dict(scenario='edit',normalized_events=1,alert_counts={})])
        self.save()
    def save(self):
        data=(json.dumps(self.row)+'\n').encode()
        (self.group/'labeled-events.jsonl').write_bytes(data)
        (self.group/'dataset-manifest.json').write_text(json.dumps(dict(group_id='run-a',events=1,
            validation_passed=True,sha256=hashlib.sha256(data).hexdigest())))
        (self.group/'benign-report.json').write_text(json.dumps(self.report))
    def test_valid_group_remains_unassigned(self):
        self.assertEqual(check_group(self.group)['split'],'unassigned')
        self.assertEqual(catalog(self.root)['total_events'],1)
    def test_modified_data_rejected(self):
        with (self.group/'labeled-events.jsonl').open('a') as f:f.write('\n')
        self.assertEqual(catalog(self.root)['total_groups'],0)
        self.assertIn('checksum',catalog(self.root)['rejected'][0]['reason'])
    def test_wrong_group_rejected_even_with_updated_hash(self):
        self.row['group_id']='run-b';self.save()
        with self.assertRaisesRegex(ValueError,'group mismatch'):check_group(self.group)
    def test_lost_events_rejected(self):
        self.report['decoder']['events_lost']=1;self.save()
        with self.assertRaisesRegex(ValueError,'lost ETW'):check_group(self.group)
    def test_failed_validation_rejected(self):
        self.report['failures']=['missing write'];self.save()
        with self.assertRaisesRegex(ValueError,'validation'):check_group(self.group)
    def test_invalid_process_identity_rejected(self):
        self.row['process_instance']='other';self.save()
        with self.assertRaisesRegex(ValueError,'identity'):check_group(self.group)
    def test_native_utility_group_accepted_with_provenance(self):
        self.row['scenario']='tar_create';self.row['provenance']='windows_native_utilities'
        self.report['scenarios'][0]['scenario']='tar_create';self.save()
        path=self.group/'dataset-manifest.json';manifest=json.loads(path.read_text())
        manifest['source']='windows_native_utilities';path.write_text(json.dumps(manifest))
        self.assertEqual(check_group(self.group)['source'],'windows_native_utilities')
    def test_native_scenario_not_accepted_as_custom_generator(self):
        self.row['scenario']='tar_create';self.report['scenarios'][0]['scenario']='tar_create';self.save()
        with self.assertRaisesRegex(ValueError,'Unknown scenario'):check_group(self.group)
