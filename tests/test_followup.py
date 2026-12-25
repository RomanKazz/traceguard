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


class ValidationTests(unittest.TestCase):
    def test_validation_misses_and_paired_times_reported_in_the_study(self):
        result = load(external.DATA / "reprod_validation_results.json")
        self.assertEqual(result["known"], 12)
        self.assertEqual(result["no_windows"], [47, 89, 59, 313])
        self.assertEqual(result["totals"]["original_combined"], 8)
        self.assertFalse(result["only_forest"] or result["only_rule"])
        pairs = {}
        for record in result["records"]:
            for clock in record["timing"]:
                if record["member"] in result["no_windows"]:
                    self.assertEqual(clock["shared_paths"], 0)
                    self.assertEqual(clock["renames"] > 0, record["member"] == 59)
                if clock["forest_s"] is not None and clock["rule_s"] is not None:
                    self.assertNotIn(record["member"], pairs)
                    pairs[record["member"]] = clock["rule_s"] - clock["forest_s"]
        self.assertEqual({k for k, dt in pairs.items() if dt > 0}, {337, 211, 294, 230})
        self.assertEqual({k for k, dt in pairs.items() if dt < 0}, {167})
        self.assertEqual({k for k, dt in pairs.items() if dt == 0}, {378, 68, 260})
        self.assertAlmostEqual(max(pairs.values()), 9.66, places=2)

    def test_recordings_follow_both_previous_groups(self):
        members = external.cohort("validation")
        self.assertEqual(members, load(external.DATA / "reprod_extension.json")["members"][37:49])
        self.assertFalse(set(members).intersection(external.cohort("holdout")))
        self.assertEqual(len(set(members)), 12)
        with self.assertRaises(ValueError):
            external.cohort("unknown")

    @staticmethod
    def example(member, instances):
        model = dict(names=["x"] * 10, trees=[[[0, 0.5, 1, 2], [0.0], [1.0]]], threshold=0.5)
        row = dict(member=member, instances=instances)
        item = external.assess(row, dict.fromkeys(("context", "original", "expanded"), model))
        external.compare_volume(row, item, dict(forward=0.5, reverse=0.5))
        return item

    def test_log_vote_is_a_union_but_clocks_are_per_instance(self):
        zero = [0.0] * 10
        high = [1.0] * 10
        a = dict(events=4, forward=[[20_000_000, high]], reverse=[[0, zero]])
        b = dict(events=2, forward=[], reverse=[[3_000_000, high]])
        log = self.example(10, [a, b])
        self.assertEqual([t["forest_s"] for t in log["timing"]], [2.0, 0.3])
        self.assertEqual([t["rule_s"] for t in log["timing"]], [0.0, None])
        totals = external.summarize([log])
        self.assertEqual(totals["both_orders"], [10])
        self.assertEqual(totals["totals"]["original_combined"], 1)
        self.assertEqual(totals["totals"]["rule_combined"], 1)

    def test_no_gate_versus_unknown_and_disagreement(self):
        empty = self.example(1, [])
        no_score = self.example(2, [dict(events=4, forward=[], reverse=[])])
        rule = self.example(3, [dict(events=3, forward=[[1, [0] * 10]], reverse=[])])
        forest = self.example(4, [dict(events=3, forward=[], reverse=[[1, [1] * 10]])])
        summary = external.summarize([empty, no_score, rule, forest])
        self.assertIsNone(empty["rule_combined"])
        self.assertIs(no_score["rule_combined"], False)
        self.assertEqual(summary["known"], 3)
        self.assertEqual(summary["unknown"], [1])
        self.assertEqual(summary["no_windows"], [2])
        self.assertEqual(summary["only_rule"], [3])
        self.assertEqual(summary["only_forest"], [4])

    def test_path_overlap_is_distinct_and_includes_old_and_new_names(self):
        writes = [(0, external.WRITE, i, 0, n, 0) for i, n in ((1, 9), (1, 4), (2, 8), (3, 0), (7, 1))]
        moves = [(1, external.RENAME, 1, 2, 0, 0), (2, external.RENAME, 3, 4, 0, 0)]
        self.assertEqual(external.operation_counts(writes + moves), dict(writes=4, renames=2, shared_paths=2))
        self.assertEqual(external.operation_counts(moves)["shared_paths"], 0)
        self.assertEqual(external.operation_counts(writes)["shared_paths"], 0)

    def test_counts_are_per_instance_and_only_cover_observed_events(self):
        record = dict(events=34, writes=6, renames=0, shared_paths=0, forward=[], reverse=[])
        result = self.example(47, [record])
        self.assertEqual(result["timing"][0]["writes"], 6)
        self.assertIsNone(result["timing"][0]["window_s"])
        for bad in (dict(renames=29), dict(writes=-1), dict(renames=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.example(47, [dict(record, **bad)])

    def test_first_six_log_decisions_can_hide_timing_differences(self):
        records = load(external.DATA / "reprod_holdout_results.json")["records"]
        pairs = [
            (t["forest_s"], t["rule_s"])
            for r in records
            for t in r["timing"]
            if t["forest_s"] is not None and t["rule_s"] is not None
        ]
        self.assertEqual(
            [sum(f < q for f, q in pairs), sum(f == q for f, q in pairs), sum(f > q for f, q in pairs)],
            [4, 1, 1],
        )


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
