"""Public consistency checks and small, independent examples of grouped fitting."""

import contextlib
import io
import unittest

from traceguard import api_validation as api

try:
    import numpy as np
    import sklearn
except ImportError:
    np = sklearn = None


class PublishedAPI(unittest.TestCase):
    def test_numeric_rows_are_disjoint_by_prefix_and_all_folds_count(self):
        with contextlib.redirect_stdout(io.StringIO()):
            data = api.check()
        report = data["summary"]
        self.assertEqual(len(report["folds"]), 5)
        for key in ("total", "groups", "malware", "benign"):
            self.assertEqual(sum(fold[key] for fold in report["folds"]), report["pooled"][key])
        for method in api.COLUMNS:
            for field in ("tp", "tn", "fp", "fn"):
                self.assertEqual(
                    sum(fold["performance"][method][field] for fold in report["folds"]),
                    report["pooled"]["performance"][method][field],
                )
        self.assertEqual((report["pooled"]["malware"], report["pooled"]["benign"]), (12580, 603))

    def test_rejects_split_group_and_illegal_predictions(self):
        header = ",".join(api.HEADER) + "\n"
        row = ",".join(["0"] * len(api.COLUMNS))
        sample = header + "1,1,1," + row + "\n2,1,0," + row + "\n"
        with self.assertRaisesRegex(ValueError, "multiple folds"):
            api.summarize(sample.encode("ascii"))
        with self.assertRaisesRegex(ValueError, "Malformed"):
            api.summarize((header + "1,1,1,2" + row[1:] + "\n").encode("ascii"))

    def test_single_pair_per_fold_demonstrates_group_weighting(self):
        lines = [",".join(api.HEADER)]
        for fold in range(1, 6):
            # Two positive groups per fold. One is three times as large.
            for group, y, predicted in ((1, 1, 1), (1, 1, 1), (1, 1, 1), (2, 1, 0), (3, 0, 0)):
                lines.append(
                    ",".join(map(str, [fold, (fold - 1) * 3 + group, y] + [predicted] * len(api.COLUMNS)))
                )
        result = api.summarize(("\n".join(lines) + "\n").encode("ascii"))
        self.assertEqual(result["pooled"]["performance"]["pairs_100"]["balanced_accuracy"], 0.875)
        self.assertEqual(result["sensitivity"]["balanced_by_prefix"]["pairs_100"], 0.75)


@unittest.skipIf(np is None or sklearn is None, "Install locked ML dependencies for the fit tests")
class GroupedModels(unittest.TestCase):
    def test_prefix_partition_keeps_all_replicates_together(self):
        groups = np.repeat(np.arange(20), 4)
        y = np.tile([0, 1, 0, 1], 20)
        held = []
        for train, test in api.grouped_folds(y, groups, "outer"):
            held.extend(test.tolist())
            self.assertFalse(set(groups[train]).intersection(groups[test]))
        self.assertEqual(sorted(held), list(range(len(y))))

    def test_call_counts_and_summaries_do_not_see_the_suffix(self):
        codes = np.array([[2, 2, 0, 306], [2, 2, 0, 7]])
        actual = api.count_matrix(codes[:, :3])
        self.assertTrue(np.array_equal(actual[0], actual[1]))
        self.assertEqual(actual[0, [0, 2, 306, 307, 308, 309]].tolist(), [1, 2, 0, 2, 1, 2])

    def test_best_rule_matches_a_brute_force_search_in_both_directions(self):
        rng = np.random.default_rng(42)
        for _ in range(12):
            x = rng.integers(0, 6, (17, 6))
            y = np.r_[np.zeros(6, dtype=int), np.ones(11, dtype=int)]
            options = []
            for col in range(x.shape[1]):
                for t in range(int(x.max()) + 2):
                    for direction in (0, 1):
                        predicted = (x[:, col] >= t) ^ bool(direction)
                        tp = int(predicted[y == 1].sum())
                        tn = int((~predicted[y == 0]).sum())
                        options.append((tp * 6 + tn * 11, tp, -col, -t, -direction))
            self.assertEqual(api.one_condition(x, y), tuple(-v for v in max(options)[2:]))

    def test_calibration_keeps_tied_scores_together(self):
        y = np.array([0] * 20 + [1] * 4)
        p = np.array([0.8, 0.8] + [0.2] * 18 + [0.8, 0.9, 0.95, 0.9])
        self.assertEqual(api.choose_limit(y, p), dict(cutoff=0.9, tp=3, fp=0))
        self.assertEqual(api.choose_limit(y, np.ones(24)), dict(cutoff=None, tp=0, fp=0))

    def test_calibration_with_one_permitted_false_alarm(self):
        y = np.array([0] * 20 + [1] * 2)
        p = np.array([0.91] + [0.1] * 19 + [0.6, 0.8])
        self.assertEqual(api.choose_limit(y, p), dict(cutoff=0.6, tp=2, fp=1))


if __name__ == "__main__":
    unittest.main()
