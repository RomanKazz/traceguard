import copy
import unittest
from traceguard.features import extract, model_vector, FEATURE_NAMES
from traceguard.model import FileEvent


def row(time='2026-01-01T00:00:01Z', group='run', pid=7, start='2026-01-01T00:00:00Z',
        action='write', path='C:\\a.txt', success=True, target=None):
    event=dict(timestamp_utc=time,process_start_utc=start,pid=pid,image_path='C:\\app.exe',
               image_sha256=None,action=action,path=path,target_path=target,source='etw',success=success)
    return dict(event=event,group_id=group,process_instance=FileEvent.from_dict(event).process_instance,
                label='benign',scenario='edit')

class FeatureTests(unittest.TestCase):
    def test_half_open_boundaries(self):
        result=extract([row('2026-01-01T00:00:01.9999999Z'),row('2026-01-01T00:00:02Z')])
        self.assertEqual(len(result),2)
        self.assertEqual([r['features']['operation_count'] for r in result],[1,1])
    def test_group_and_process_lifetimes_separate(self):
        rows=[row(group='a'),row(group='b'),row(group='a',start='2026-01-01T00:00:00.500000Z')]
        self.assertEqual(len(extract(rows)),3)
    def test_status_and_case_normalized_path_counts(self):
        rows=[row(path='C:\\A.txt'),row(path='c:\\a.TXT',success=None),row(action='delete',success=False)]
        f=extract(rows)[0]['features']
        self.assertEqual((f['operation_count'],f['distinct_source_paths'],f['distinct_write_paths']),(3,1,1))
        self.assertEqual((f['failed_count'],f['unknown_result_count']),(1,1))
        self.assertEqual(f['repeat_write_fraction'],0.5)
    def test_rename_target_not_two_operations(self):
        f=extract([row(action='rename',target='C:\\b.txt')])[0]['features']
        self.assertEqual((f['operation_count'],f['distinct_source_paths'],f['distinct_rename_targets']),(1,1,1))
    def test_identity_and_labels_do_not_change_vector(self):
        original=row(); changed=copy.deepcopy(original)
        changed['group_id']='other'; changed['scenario']='backup';changed['label']='test_label'
        changed['event']['image_path']='D:\\other.exe';changed['event']['pid']=999
        changed['event']['path']='D:\\unrelated.txt'
        changed['process_instance']=FileEvent.from_dict(changed['event']).process_instance
        self.assertEqual(model_vector(extract([original])[0]),model_vector(extract([changed])[0]))
    def test_mixed_labels_rejected_instead_of_splitting_by_label(self):
        a=row();b=row();b['label']='other'
        with self.assertRaisesRegex(ValueError,'Mixed labels'):extract([a,b])
    def test_order_and_silent_intervals(self):
        a=row('2026-01-01T00:00:01.100000Z');b=row('2026-01-01T00:00:01.400000Z')
        self.assertEqual(extract([b,a]),extract([a,b]))
        self.assertEqual(extract([a,b])[0]['features']['active_span_ms'],300)
        self.assertEqual(len(extract([a,row('2026-01-01T00:00:20Z')])),2)
    def test_strict_feature_allowlist(self):
        r=extract([row()])[0];r['features']['pid']=7
        with self.assertRaises(ValueError):model_vector(r)
    def test_nonfinite_rejected(self):
        r=extract([row()])[0];r['features']['active_span_ms']=float('nan')
        with self.assertRaises(ValueError):model_vector(r)
    def test_window_size_and_zero_write_ratio(self):
        with self.assertRaises(ValueError):extract([],0)
        result=extract([row(action='delete')],5)
        self.assertEqual(len(model_vector(result[0])),len(FEATURE_NAMES))
        self.assertEqual(result[0]['features']['repeat_write_fraction'],0)
        self.assertEqual(extract([]),[])
