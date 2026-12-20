import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceguard.features import FEATURE_NAMES, extract
from traceguard.ml import predict_windows
from traceguard.ml_v2 import calibration_threshold, load_collection, metrics
from test_features import row


class FixedModel:
    def decision_function(self, values): return [-0.1] * len(values)


class V2ThresholdTests(unittest.TestCase):
    def bundle(self):
        return dict(model=FixedModel(), feature_order=list(FEATURE_NAMES), feature_schema_version=1, window_seconds=1)

    def test_legacy_threshold_preserved(self):
        self.assertTrue(predict_windows(self.bundle(), extract([row()]))[0]['is_anomaly'])

    def test_missing_and_nonfinite_predictions_rejected(self):
        for scores in ([], [math.nan], [math.inf], [0, 0]):
            with patch.object(FixedModel, 'decision_function', return_value=scores):
                with self.assertRaisesRegex(ValueError, 'finite score'):
                    predict_windows(self.bundle(), extract([row()]))

    def test_saved_threshold_changes_flag_not_raw_score(self):
        bundle = self.bundle()
        bundle['decision_threshold'] = -.2
        score = predict_windows(bundle, extract([row()]))[0]
        self.assertEqual(score['decision_function'], -.1)
        self.assertFalse(score['is_anomaly'])

    def test_threshold_boundary_is_strict(self):
        bundle = self.bundle()
        bundle['decision_threshold'] = -.1
        self.assertFalse(predict_windows(bundle, extract([row()]))[0]['is_anomaly'])

    def test_invalid_thresholds_rejected(self):
        for value in (float('nan'), float('inf'), True, '0'):
            bundle = self.bundle()
            bundle['decision_threshold'] = value
            with self.assertRaises(ValueError): predict_windows(bundle, extract([row()]))

    def test_calibration_policy_fixed_and_capped(self):
        self.assertEqual(calibration_threshold([.1, .2]), 0)
        self.assertEqual(calibration_threshold([-.1, -.2, .2]), -.2)
        for values in ([], [math.nan], [math.inf]):
            with self.assertRaises(ValueError): calibration_threshold(values)

    def test_multiple_windows_do_not_inflate_scenario_alerts(self):
        rows = extract([row()]) * 2
        result = metrics(rows, [dict(is_anomaly=True), dict(is_anomaly=False)])
        self.assertEqual(result['windows'], 2)
        self.assertEqual(result['alert_scenarios'], 1)

    def test_split_reassignment_is_rejected_before_reading_features(self):
        import json
        project = Path('/unused')
        plan = json.loads((Path(__file__).resolve().parents[1] / 'experiments/benign_v2_collection.json').read_text())
        state = dict(plan=plan, plan_sha256='fixed', attempts=[
            dict(profile_id=p['id'], group_id='group-' + p['id'], split=p['split'], status='validated')
            for p in plan['profiles'] if p['split'] != 'test'])
        state['attempts'][0]['split'] = 'calibration'
        def altered(path):
            return state if path.name == 'collection.json' else plan
        with patch('traceguard.ml_v2.load', side_effect=altered), patch('traceguard.ml_v2.digest', return_value='fixed'):
            with self.assertRaisesRegex(ValueError, 'reassignment'): load_collection(project)

    def test_existing_output_cannot_be_overwritten(self):
        from traceguard.ml_v2 import run
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, 'overwritten'):
                run(Path('/unused'), Path(folder))
