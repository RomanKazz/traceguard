import unittest

from traceguard.features import FEATURE_NAMES
from traceguard.study.models import vector
from traceguard.study.report import decision_times, dominates, metrics, paired_results, validate_split


def example(path, target, success=True, same_time=False):
    a = '2026-01-01T10:00:00Z'
    b = a if same_time else '2026-01-01T10:00:00.1Z'
    return dict(window=dict(features=dict.fromkeys(FEATURE_NAMES, 0)),
                events=[dict(path=path, timestamp_utc=a, action='write', success=success),
                        dict(path=path, timestamp_utc=b, action='rename', target_path=target, success=True)])


class ComparisonTests(unittest.TestCase):
    def test_numeric_relationships_do_not_depend_on_names(self):
        x = example('a.txt', 'a.txt.data')
        y = example('b.log', 'b.log.md')
        y['window']['metadata'] = dict(label='anything', pid=23)
        self.assertEqual(vector(x), vector(y))
        self.assertEqual(vector(x)[-3:], [1, 1, 1])

    def test_extension_replacement_and_temporary_save(self):
        self.assertEqual(vector(example('x.txt', 'x.md'))[-3:], [1, 0, 1])
        self.assertEqual(vector(example('x.txt', 'x.final.txt'))[-3:], [0, 0, 1])
        self.assertEqual(vector(example('x.tmp', 'x'))[-3:], [1, 0, 1])

    def test_no_order_or_success_no_pair(self):
        self.assertEqual(vector(example('x.txt', 'x.md', same_time=True))[-1], 0)
        self.assertEqual(vector(example('x.txt', 'x.md', success=None))[-1], 0)

    def test_repeated_paths_count_once(self):
        x = example('a.txt', 'a.txt.data')
        x['events'] *= 2
        self.assertEqual(vector(x)[-3:], [1, 1, 1])

    def test_guest_time_not_anomaly_strength_selects_first_signal(self):
        point = dict(tick=120, suffix=1, lr14=0.5, lr17=0.4, forest=0, anomaly=False)
        receipt = dict(receipt_qpc=112, warning=dict(priority='review'))
        result = decision_times([dict(point, tick=160, lr14=0.9, anomaly=True),point],receipt,0.5)
        self.assertEqual(result['lr14'],120)
        self.assertEqual(result['rapid'],112)
        self.assertEqual(result['priority'],160)
        self.assertIsNone(result['forest'])

    def test_missed_trial_is_not_a_zero_delay(self):
        rows = [dict(simulation=True, first_ms={'m':ms}, timely=[]) for ms in (120, None)]
        rows.append(dict(simulation=False, first_ms={'m':40}, timely=[]))
        self.assertEqual(metrics(rows, 'm'), dict(detected=1, missed=1, timely=0, false_alarms=1, median_ms=120))

    def test_equal_totals_do_not_imply_equal_per_process_results(self):
        rows = [dict(scenario='simulation-paced',first_ms=dict(forest=a, suffix=b))
                for a,b in [(100,300),(200,200),(None,400),(500,None),(None,None)]]
        self.assertEqual(paired_results(rows),dict(same_decisions=3, paced_rule_minus_forest_ms=[200,0],
                                                   forest_earlier=1, ties=1))

    def test_a_gain_cannot_hide_regression_on_another_metric(self):
        baseline = dict(detected=8, timely=4, false_alarms=4)
        self.assertFalse(dominates(dict(baseline, detected=12), baseline))
        self.assertFalse(dominates(dict(baseline, false_alarms=3, timely=3), baseline))
        self.assertTrue(dominates(dict(baseline, false_alarms=3), baseline))

    def test_reject_training_overlap_pre_freeze_and_incomplete_split(self):
        freeze = dict(frozen_utc='2026-01-02T00:00:00+00:00', train=dict(sources={'20260104T000000000Z-liveai':'a'}))
        plan = dict(test=['x'])
        trial = dict(group='20260103T000000000Z-liveai', profile='x', error=None)
        validate_split([trial],plan,freeze)
        for bad in [[], [dict(trial, group='20260101T000000000Z-liveai')],
                    [dict(trial, group='20260104T000000000Z-liveai')],
                    [dict(trial, error='loss'),trial], [dict(trial, profile='y')]]:
            with self.assertRaises(ValueError):
                validate_split(bad,plan,freeze)
