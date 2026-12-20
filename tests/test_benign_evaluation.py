import unittest
from traceguard.live_ai_report import summarize_benign


class BenignEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.audit = dict(scenarios=[dict(scenario='copy', process_instance='7@start',
                                        normalized_events=4, expected_outputs=4, observed_outputs=4,
                                        alert_counts={'mass_change': 1})])
    def prediction(self, instance='7@start', anomaly=True):
        return dict(metadata=dict(process_instance=instance), is_anomaly=anomaly, decision_function=-.1 if anomaly else .1)

    def test_multiple_alert_windows_count_as_one_scenario(self):
        result = summarize_benign(self.audit, [self.prediction(), self.prediction()])
        self.assertEqual(result['false_positive_scenarios'], 1)
        self.assertEqual(result['false_positive_windows'], 2)

    def test_missing_score_is_not_true_negative(self):
        result = summarize_benign(self.audit, [])
        self.assertEqual(result['evaluated_scenarios'], 0)
        self.assertIsNone(result['scenarios'][0]['model_false_positive'])

    def test_pid_reuse_and_foreign_process_scores_not_attributed(self):
        result = summarize_benign(self.audit, [self.prediction('7@other'), self.prediction(anomaly=False)])
        self.assertEqual(result['scored_windows'], 1)
        self.assertEqual(result['false_positive_scenarios'], 0)
