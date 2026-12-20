import copy
from pathlib import Path
import tempfile
import unittest
from traceguard.ml import partition, baseline_flags, run
from traceguard.features import extract, model_vector
from test_features import row

class MlBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.raw=[row(group='train'),row(group='test')]
        self.rows=extract(self.raw)
        self.config=dict(train_groups=['train'],test_groups=['test'],baseline=dict(
            protected_roots=['C:\\'],allowed_image_sha256=[],burst_file_count=2,burst_window_seconds=10))
    def test_train_and_holdout_are_separate(self):
        train,test=partition(self.rows,self.config)
        self.assertEqual([r['metadata']['group_id'] for r in train],['train'])
        self.assertEqual([r['metadata']['group_id'] for r in test],['test'])
    def test_holdout_change_cannot_change_training_vectors(self):
        train,_=partition(self.rows,self.config)
        modified=copy.deepcopy(self.rows)
        for r in modified:
            if r['metadata']['group_id']=='test':r['features']['operation_count']=99999
        changed,_=partition(modified,self.config)
        self.assertEqual([model_vector(r) for r in train],[model_vector(r) for r in changed])
    def test_overlapping_groups_rejected(self):
        self.config['test_groups'].append('train')
        with self.assertRaises(ValueError):partition(self.rows,self.config)
    def test_unassigned_group_rejected(self):
        self.rows+=extract([row(group='extra')])
        with self.assertRaises(ValueError):partition(self.rows,self.config)
    def test_duplicate_group_rejected(self):
        self.config['train_groups']*=2
        with self.assertRaises(ValueError):partition(self.rows,self.config)
    def test_nonbenign_training_rejected(self):
        for r in self.rows:
            if r['metadata']['group_id']=='train':r['metadata']['label']='attack'
        with self.assertRaisesRegex(ValueError,'benign'):partition(self.rows,self.config)
    def test_rules_replayed_separately_per_recording(self):
        # Same PID/start in two recordings must not pool changes across groups.
        self.raw[1]['event']['path']='C:\\b.txt'
        flags=baseline_flags(extract(self.raw),self.raw,self.config)
        self.assertEqual([f['mass_change'] for f in flags],[False,False])
        self.assertTrue(all(f['policy_violation'] for f in flags))

class SavedModelInputTests(unittest.TestCase):
    def test_existing_model_is_preserved_when_refitting(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            model = output / 'model.joblib'
            model.write_bytes(b'frozen')
            with self.assertRaisesRegex(ValueError, '--output'):
                run(output, output, output / 'config.json', output)
            self.assertEqual(model.read_bytes(), b'frozen')

    def test_wrong_window_duration_rejected_before_prediction(self):
        from traceguard.features import FEATURE_NAMES
        from traceguard.ml import predict_windows
        bundle=dict(feature_order=list(FEATURE_NAMES),feature_schema_version=1,window_seconds=5,model=None)
        with self.assertRaisesRegex(ValueError,'duration'):
            predict_windows(bundle,extract([row()]))
    def test_wrong_column_order_rejected(self):
        from traceguard.features import FEATURE_NAMES
        from traceguard.ml import predict_windows
        bundle=dict(feature_order=list(reversed(FEATURE_NAMES)),feature_schema_version=1,window_seconds=1,model=None)
        with self.assertRaisesRegex(ValueError,'schema'):
            predict_windows(bundle,extract([row()]))
