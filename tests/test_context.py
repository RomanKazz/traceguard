"""Checks on the held-out ETW comparison. No guest, private recordings or optional libraries."""

import copy
import csv
import json
import unittest

from traceguard.context import capture, evidence, features, learn, metrics
from traceguard.context.features import READ, CREATE, DELETE, WRITE, RENAME, PLAN_DATA
from traceguard.native_suite import load


def read(tick, file, count):
    return [tick, READ, file, 0, count, 0]


def write(tick, file, count):
    return [tick, WRITE, file, 0, count, 0]


def move(tick, file):
    return [tick, RENAME, file, 100 + file, 0, 3]


class ReadWriteFeatures(unittest.TestCase):
    def test_partial_reads_and_writes_are_added(self):
        operations = [read(0, 1, 25), read(1, 1, 75), write(2, 1, 30), write(3, 1, 20), move(3, 1)]
        self.assertEqual(features.context(operations), [1, 1, 0, 1, 0, 1, 0, 0.5, 0, 0.5])

    def test_interleaving_and_two_directions(self):
        ops = [read(0, 1, 10), read(0, 2, 20), write(1, 1, 20), write(2, 2, 10), move(3, 1), move(4, 2)]
        self.assertEqual(features.context(ops), [1, 1, 0, 1, 0, 0.5, 0.5, 0.5, 1, 0.25])

    def test_fixture_creation_does_not_inflate_transfer_after_read(self):
        ops = [write(0, 1, 500), read(1, 1, 100), write(2, 1, 10), move(3, 1)]
        self.assertEqual(features.context(ops)[9], 0.9)

    def test_later_read_cannot_explain_earlier_write(self):
        ops = [write(0, 1, 20), read(1, 1, 100), move(2, 1)]
        self.assertEqual(features.context(ops), [1, 1, 0, 0, 0, 0, 0, 0, 0, 0])

    def test_create_and_delete_clear_pending_transfers(self):
        for op in (CREATE, DELETE):
            self.assertEqual(
                features.context([read(0, 1, 5), write(1, 1, 1), [2, op, 1, 0, 0, 0], move(3, 1)]), [0.0] * 10
            )

    def test_no_decision_from_same_source_twice(self):
        events = [write(1, 1, 4), move(2, 1), write(3, 1, 3), move(4, 1)]
        self.assertEqual(list(features.replay(events, 100)), [])

    def test_inclusive_one_second_gate_expiration(self):
        events = [write(1, 1, 4), move(2, 1), write(20, 2, 1), move(101, 2)]
        self.assertEqual(len(list(features.replay(events, 100))), 1)
        events[-1][0] += 1
        self.assertEqual(list(features.replay(events, 100)), [])

    def test_future_observations_do_not_change_first_decision(self):
        events = [write(1, 1, 4), move(2, 1), write(3, 2, 1), move(4, 2)]
        (first,) = list(features.replay(events, 100))
        extended = events + [read(5, 3, 200), write(6, 3, 1), move(7, 3)]
        self.assertEqual(list(features.replay(extended, 100))[0], first)

    def test_reads_keep_legacy_window_and_its_capacity_unchanged(self):
        events = [write(1, 1, 4), move(2, 1), write(3, 2, 1), move(4, 2)]
        with_reads = events[:2] + [read(3, 2, 1)] * 1050 + events[2:]
        self.assertEqual(next(features.replay(events, 100))[1], next(features.replay(with_reads, 100))[1])

    def test_rejects_bad_clock_and_non_numeric_or_invalid_values(self):
        for bad in (
            [2, 4, 0, 0, 0, 0],
            [1, READ, 1, 0, "text", 0],
            [1, RENAME, 1, 1, 0, 1],
            [1, WRITE, 2, 0, -1, 0],
            [0, READ, 1, 0, 1, 0],
            [2, READ, True, 0, 1, 0],
        ):
            with self.assertRaises(ValueError):
                list(features.replay([read(1, 1, 2), bad], 1))
        with self.assertRaises(ValueError):
            list(features.replay([], 0))


class ContextComparisons(unittest.TestCase):
    def test_frozen_plan_has_no_common_task_or_forbidden_input(self):
        names = [name for phase in ("train", "test") for pair in PLAN_DATA[phase] for name in pair]
        self.assertEqual(len(set(names)), len(names))
        self.assertEqual(len(features.NAMES), 10)
        self.assertTrue(set(features.NAMES).isdisjoint(PLAN_DATA["forbidden_inputs"]))

    def test_choose_cutoff_by_process_and_tie_priority(self):
        self.assertEqual(learn.calibrate([(0, 0.4), (1, 0.6)]), 0.5)
        self.assertEqual(learn.calibrate([(0, 0.5), (1, 0.5)]), 0.5)
        self.assertEqual(learn.calibrate([(0, 0.5), (1, 0.8), (1, 0.65)]), 0.55)
        with self.assertRaises(ValueError):
            learn.calibrate([(1, 0.5)])

    def test_volume_temporary_exemption_and_prominent_unread(self):
        self.assertEqual(learn.rule_volume([0] * 10), 1)
        self.assertEqual(learn.rule_volume([1, 0, 1, 0, 0, 0, 0, 0, 0, 0.7]), 0)
        self.assertEqual(learn.rule_volume([1, 1, 0, 1, 0, 1, 0, 0.7, 0, 0.7]), 0.7)

    def test_end_instant_is_late_and_a_process_counts_only_once(self):
        w = dict(x=[0] * 10, old=[0] * 17, base=0.6, alert=True, published=200)
        c = dict(windows=[w, w], session=1, job="ps_upper", y=0, end=200, first=100, frequency=1000)
        frozen = load(features.FREEZE)
        row = metrics.decision(c, frozen)
        self.assertEqual((row["forest"], row["forest_timely"], row["forest_ms"]), (1, 0, 100))
        self.assertNotIn("volume_ms", row)
        self.assertEqual(metrics.decision(dict(c, end=201), frozen)["forest_timely"], 1)
        none = metrics.decision(dict(c, windows=[]), frozen)
        self.assertTrue(all(none[key] == 0 for key in metrics.METHODS))
        self.assertIsNone(none["forest_ms"])

    def test_balanced_accuracy_on_unequal_classes(self):
        rows = [dict(loss=1, unread=1), dict(loss=0, unread=1), dict(loss=0, unread=0)]
        result = metrics.rates(rows, "unread")
        self.assertEqual((result["balanced_accuracy"], result["precision"]), (0.75, 0.5))

    def test_conflicting_cases_bound_only_the_observed_inputs(self):
        cases = [
            dict(job=name, session=1, y=y, windows=[{"x": [1, 2]}])
            for y, name in enumerate(PLAN_DATA["test"][-1])
        ]
        result = metrics.ambiguity(cases)
        self.assertEqual((result["unavoidable_errors"], result["accuracy_ceiling"]), (1, 0.5))

    def test_no_unknown_build_pair_can_bypass_same_code_check(self):
        comparison = load(features.DATA / "context_builds.json")
        a, b = [dict(comparison[p], phase=p, powershell=comparison["powershell"]) for p in ("train", "test")]
        self.assertTrue(capture.same_build(a, b))
        for key in ("collector", "fixture", "powershell"):
            self.assertFalse(capture.same_build(a, dict(b, **{key: "other"})))

    def test_tree_shape_and_feature_width(self):
        for bad in ([[0, 0, 1, 1], [0.5]], [[3, 0, 1, 2], [0], [1]], [[0.5], [1]], [[1, 0, 0, 0]]):
            with self.assertRaises(ValueError):
                evidence.inspect_trees([bad], 1, 2, 3)

    def test_public_release_recalculates_all_methods_and_clock_checks(self):
        data = metrics.publish()
        self.assertEqual(data["train"]["processes"], 128)
        self.assertEqual(data["test"]["processes"], 216)
        with features.TABLE.open(encoding="utf-8") as file:
            table = list(csv.DictReader(file))
        self.assertEqual(len({(r["session"], r["job"]) for r in table}), 216)
        for key in metrics.METHODS:
            result = data["overall"][key]
            self.assertEqual(result["tp"] + result["fn"], 108)
            self.assertEqual(result["tn"] + result["fp"], 108)
            self.assertEqual(sum(int(r[key]) for r in table), result["tp"] + result["fp"])
        self.assertEqual(len(data["by_job"]), 18)

    def test_cannot_inject_metadata_or_change_outcome(self):
        original = json.loads(features.TEST.read_text(encoding="utf-8").splitlines()[0])
        for change in (
            "path",
            "pid",
            "preserved",
            "publication",
            "wrong alert",
            "event lost",
            "missing event",
        ):
            session = copy.deepcopy(original)
            c = next(iter(session["cases"].values()))
            if change == "publication":
                c["scores"][0][-1] = 0
            elif change == "wrong alert":
                c["scores"][0][3] = not c["scores"][0][3]
            elif change == "event lost":
                session["lost"] = 1
            elif change == "missing event":
                c["events"].pop()
            else:
                c[change] = "unwanted"
            with self.assertRaises(ValueError, msg=change):
                evidence.verify_session(session, "test", 1)


if __name__ == "__main__":
    unittest.main()
