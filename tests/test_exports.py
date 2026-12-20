"""Audit the candidate fit and the held-out export comparison without Windows or ML dependencies."""

import contextlib
import io
import json
import unittest

from traceguard.context import export_fit as fit, exports


def first():
    return json.loads(fit.EVENTS.read_bytes().splitlines()[0])


class ExportStudy(unittest.TestCase):
    def test_expanded_training_has_no_followup_jobs(self):
        cases = fit.training()
        self.assertEqual(len(cases), 160)
        self.assertEqual(sum(len(c["windows"]) for c in cases), 3008)
        self.assertFalse(set(exports.counts(1)).intersection(c["job"] for c in cases))
        self.assertEqual({c["group"] for c in cases}, set(range(11)))
        self.assertTrue(all(c["y"] == 0 for c in cases if c["group"] >= 8))
        self.assertEqual({c["job"] for c in cases if c["group"] == 8}, {"csv_atomic", "csv_staging"})

    def test_change_in_false_alerts_alone_does_not_pass(self):
        with contextlib.redirect_stdout(io.StringIO()):
            data = exports.report()
        overall = data["overall"]
        self.assertEqual(
            (data["attempts"], data["sessions"], data["lost"], data["watcher_errors"]), (8, 8, 0, 0)
        )
        self.assertEqual((overall["processes"], overall["scored"], overall["windows"]), (96, 96, 1344))
        self.assertEqual(
            {k: (m["tp"], m["fp"]) for k, m in overall["metrics"].items()},
            dict(
                previous=(0, 0),
                forest=(40, 24),
                candidate=(32, 4),
                volume=(40, 32),
                volume_refit=(40, 8),
                tree2=(32, 16),
            ),
        )
        self.assertEqual(overall["paired"]["incomplete"]["forest_only"], 8)
        self.assertEqual(overall["paired"]["complete"]["forest_only"], 20)
        self.assertFalse(overall["improved"])
        self.assertEqual(
            data["post_hoc"],
            dict(
                distinct_sequences=68,
                conflicting_sequences=8,
                identical_pairs_by_task=[0, 0, 0, 0, 8, 8],
                unavoidable_errors=16,
                max_correct=80,
            ),
        )

    def test_corrupted_output_or_mismatched_program_fails(self):
        model, summary = fit.frozen()
        for name, key, wrong in (
            ("xml_subset", "source", "0" * 64),
            ("xml_table", "retained", 1),
            ("html_titles", "exported", 1),
            ("new_sheet", "seed", 100),
            ("duplicate_rows", "retained", 0),
        ):
            s = first()
            s["cases"][name]["output"][key] = wrong
            with self.subTest(field=key), self.assertRaises(ValueError):
                list(exports.evaluate_session(s, 1, model, summary))
        for key in ("program", "events", "scores"):
            s = first()
            s["cases"]["xml_subset"][key] = "a" * 64 if key == "program" else []
            with self.subTest(key=key), self.assertRaises(ValueError):
                list(exports.evaluate_session(s, 1, model, summary))

    def test_zero_candidate_windows_remain_negative(self):
        sample = first()
        case = sample["cases"]["xml_table"]
        case["events"] = [[0, 2, 1, 0, 1, 0]] + [[i, 3, 10 + i, 20 + i, 0, 0] for i in range(8)]
        case["scores"] = []
        row = next(exports.evaluate_session(sample, 1, *fit.frozen()))
        self.assertEqual(row["windows"], 0)
        self.assertFalse(any(row[k] for k in exports.METHODS))

    def test_rejects_reordered_runs_and_score_injection(self):
        s = first()
        cases = s["cases"]
        cases["xml_table"]["scores"][0][3] = not cases["xml_table"]["scores"][0][3]
        with self.assertRaises(ValueError):
            list(exports.evaluate_session(s, 1, *fit.frozen()))
        s = first()
        s["cases"] = dict(reversed(list(s["cases"].items())))
        with self.assertRaises(ValueError):
            list(exports.evaluate_session(s, 1, *fit.frozen()))


if __name__ == "__main__":
    unittest.main()
