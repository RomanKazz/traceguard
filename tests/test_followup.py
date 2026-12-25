"""Reproducibility and failure cases for the additional Windows and PML series."""

import contextlib
import gzip
import io
import json
import unittest

from traceguard.activity import external, holdout, review
from traceguard.early import burst
from traceguard.native_suite import load
from traceguard.reprod_input import ranges


class HoldoutTests(unittest.TestCase):
    def test_comparison_retains_detections_as_a_requirement(self):
        plan, model = holdout.expanded()
        self.assertEqual(len(plan["holdout"]), 8)
        self.assertEqual(model["threshold"], 0.70)
        with contextlib.redirect_stdout(io.StringIO()):
            result = holdout.check()
        self.assertEqual(result["test"]["processes"], 128)
        self.assertFalse(result["meets_criterion"])
        self.assertEqual(result["coincident_inputs"]["equal_pairs"]["duplicate_row"], 1)
        self.assertEqual(
            [(result["overall"][m]["tp"], result["overall"][m]["fp"]) for m in ("original", "expanded")],
            [(53, 16), (39, 8)],
        )

    def test_pml_members_selected_before_scoring(self):
        plan, _ = holdout.expanded()
        logs = load(external.LOGS)
        self.assertEqual([r["member"] for r in logs], plan["members"])
        self.assertEqual(len(set(plan["members"])), 6)
        for log in logs:
            parts = list(ranges(log["volume"], log["offset"], log["bytes"]))
            self.assertEqual(sum(end - start + 1 for _, start, end, _ in parts), log["bytes"])

    def test_unknown_process_is_not_a_known_negative(self):
        models = dict.fromkeys(("context", "original", "expanded"), {})
        unknown = external.assess({"member": 1, "instances": []}, models)
        known = external.assess({"member": 1, "instances": [dict(events=2, forward=[], reverse=[])]}, models)
        self.assertIsNone(unknown["original_combined"])
        self.assertIs(known["original_combined"], False)

    def test_pml_clock_is_relative_to_each_instance(self):
        model = dict(names=["x"], trees=[[[1.0]]], threshold=0.5)
        models = dict.fromkeys(("context", "original", "expanded"), model)
        cases = [dict(events=2, forward=[[t, [1]]], reverse=[]) for t in (15_000_000, 0)]
        result = external.assess(dict(member=123, instances=cases), models)
        self.assertEqual([x["first_alert_s"] for x in result["context_times"]], [1.5, 0])
        self.assertIsNone(result["expanded_times"][0]["first_alert_s"])

    def test_external_windows_validate_even_after_an_alert(self):
        model = dict(names=["x"], trees=[[[1.0]]], threshold=0.5)
        self.assertEqual(list(external.decisions([[0, [1]]], model)), [True])
        for bad in ([2, [1]], [3, [float("nan")]], [3, []], [3, [3]], [3, [True]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                list(external.decisions([[3, [1]], bad], model))


class ReviewTests(unittest.TestCase):
    def test_only_exact_and_complete_sets_are_confirmed(self):
        a, b = "a" * 64, "b" * 64
        self.assertTrue(review.confirmed([a, b], [a, b], True))
        for ref, actual, exact in (
            ([], [], True),
            (None, None, True),
            ([a], [a], False),
            ([a], [a], 1),
            ([a], [a, b], True),
            ([a, b], [a], True),
            ([a, b], [b, a], True),
            ([a], [b], True),
            (["bad"], ["bad"], True),
            ([a] * 33, [a] * 33, True),
        ):
            with self.subTest(case=(ref, actual, exact)):
                self.assertFalse(review.confirmed(ref, actual, exact))

    def test_preserve_raw_decisions_and_report_unexpected_output(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = review.check()
        self.assertEqual(result["processes"], 128)
        self.assertEqual(
            result["tp_fp"], dict(alert=[53, 16], unresolved_alert=[53, 0], needs_review=[64, 0])
        )
        self.assertEqual(sum(r["needs_review"] and not r["alert"] for r in result["records"]), 11)
        self.assertTrue(all(not r["unresolved_alert"] or r["alert"] for r in result["records"]))


class BurstTests(unittest.TestCase):
    def test_saved_files_require_matching_name_and_digest(self):
        files = [[True, burst.ORIGINAL]] * 28 + [
            [False, burst.CHANGED],
            [False, burst.ORIGINAL],
            [True, burst.CHANGED],
            [True, "0" * 64],
        ]
        self.assertEqual(burst.count_files(files), (28, 3))
        with self.assertRaises(ValueError):
            burst.count_files(files[:-1])
        with self.assertRaises(ValueError):
            burst.count_files(files[:-1] + [[1, burst.ORIGINAL]])

    def test_replay_supervision_and_unchanged_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            data = burst.check()["results"]
        self.assertEqual(
            [data[k]["saved"] for k in ("initial", "tail", "signal", "repeat")], [41, 165, 264, 275]
        )
        for summary in data.values():
            self.assertEqual(summary["files"], 384)
            self.assertEqual(summary["observed_saved"], 0)
            self.assertEqual(len(summary["saved_per_run"]), 12)

    def test_intervention_before_first_alert_fails(self):
        with gzip.open(burst.PROOFS) as stream:
            arm = json.loads(stream.readline())
        sample = next(r for r in arm["samples"] if r["mode"] == "E")
        sample["requested"] = 0
        with self.assertRaisesRegex(ValueError, "stop request"):
            burst.summarize(arm, load(burst.PLAN), burst.model(load(burst.EARLY)))
