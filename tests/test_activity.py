"""Causality, attribution boundaries and the predeclared activity comparison."""

import csv
import json
import unittest

from traceguard.activity import archive, report, study, window as w
from traceguard.native_suite import load


def move(src, dst=None, t=0, flags=3):
    return [t, w.RENAME, src, dst if dst is not None else src + 100, 0, flags]


def read(src, size=100, t=0):
    return [t, w.READ, src, 0, size, 0]


def write(src, size=50, t=0):
    return [t, w.WRITE, src, 0, size, 0]


def aux(kind, t=0):
    return [t, kind, 0, 0, 0, 0]


def batch():
    return [move(1), write(101), move(2), write(102), move(3), write(103)]


class ActivityFeatures(unittest.TestCase):
    def test_multiple_reads_and_writes_only_before_trigger(self):
        events = [
            read(1, 30),
            read(1, 70),
            move(1),
            write(101, 20),
            write(101, 30),
            read(101, 900),
            move(2, flags=1),
            read(102),
            write(102, 100),
            move(3),
            write(103, 1),
        ]
        (result,) = list(w.replay(events, 100))
        self.assertEqual(result[0], 10)
        self.assertEqual(result[1][:10], [1, 0.5, 0, 1, 0.5, 0.5, 0, 0.25, 0.5, 0.25])
        self.assertEqual(result[1][10:14], [0.5, 0.5, 0.5, 0.85])
        self.assertAlmostEqual(result[1][14], 1 / 7)
        self.assertEqual(result[1][15:], [0, 0.5, 0, 0, 0])
        events[-1][4] = 5000
        self.assertEqual(list(w.replay(events + [write(103, 5), read(103, 8), aux(w.SET)], 100)), [result])

    def test_one_second_is_inclusive(self):
        events = batch()
        events[-1][0] = 10
        self.assertEqual(len(list(w.replay(events, 10))), 1)
        events[-1][0] += 1
        self.assertEqual(list(w.replay(events, 10)), [])

    def test_capacity_includes_current_event(self):
        events = batch()
        full = events[:-1] + [aux(w.CHILD)] * (1024 - len(events))
        self.assertEqual(len(list(w.replay(full + events[-1:], 10))), 1)
        self.assertEqual(list(w.replay(full + [aux(w.CHILD)] + events[-1:], 10)), [])

    def test_only_the_last_eight_distinct_prior_destinations(self):
        events = [read(1), move(1), write(101)]
        for src in range(2, 11):
            events.extend([move(src), write(100 + src)])
        results = list(w.replay(events, 10))
        self.assertEqual(len(results), 8)
        self.assertEqual([x[3] for _, x in results[-2:]], [1 / 8, 0.0])

    def test_zero_bytes_do_not_consume_a_move_and_chunks_do_not_repeat_it(self):
        events = batch()[:-1] + [write(103, 0), write(103), write(103)]
        self.assertEqual([i for i, _ in w.replay(events, 10)], [6])

    def test_distinct_sources_and_destinations(self):
        for rename in (move(1, 103), move(3, 101)):
            events = batch()[:4] + [rename, write(rename[3])]
            self.assertEqual(list(w.replay(events, 10)), [])
        events = batch()[:2] + [move(1, 102), write(102), move(3), write(103)]
        self.assertEqual(list(w.replay(events, 10)), [])

    def test_invalidate_and_do_not_reuse_source_read(self):
        for event in ([0, w.CREATE, 101, 0, 0, 0], [0, w.DELETE, 101, 0, 0, 0], move(101, 104)):
            events = batch()[:4] + [event] + batch()[4:]
            self.assertEqual(list(w.replay(events, 100)), [])
        for prefix in ([read(1), write(1)], [read(4), move(4, 1)]):
            ((_, v),) = list(w.replay(prefix + batch(), 10))
            self.assertEqual(v[3], 0)

    def test_auxiliary_actions_never_make_a_file_or_leak_from_future(self):
        events = [aux(w.CHILD), aux(w.SET), aux(w.SET)] + batch() + [aux(w.REMOVE)]
        ((_, v),) = list(w.replay(events, 10))
        self.assertEqual(v[-3:], [1, 1, 0])
        self.assertEqual(list(w.replay(events[:3], 10)), [])
        for e in events[3:]:
            e[0] = 11
        ((_, v),) = list(w.replay(events, 10))
        self.assertEqual(v[-3:], [0, 0, 0])
        events[-1], events[-2] = events[-2], events[-1]
        ((_, v),) = list(w.replay(events, 10))
        self.assertEqual(v[-3:], [0, 0, 1])

    def test_only_successful_scope_can_start_ancillary_observation(self):
        events = [aux(w.CHILD)] + batch()
        result = archive.summarize(events)
        self.assertEqual(result["before_file"], 1)
        self.assertEqual(result["windows"][0][0], 6)
        self.assertEqual(result["windows"][0][1][-3:], [0, 0, 0])
        self.assertEqual(archive.summarize(events[:1])["windows"], [])

    def test_reject_malformed_or_identifying_inputs(self):
        for bad in (
            [0, w.CHILD, 12, 0, 0, 0],
            [0, w.SET, 0, 0, "text", 0],
            [0, w.REMOVE, 0, 0, 0, 1],
            [0, 8, 0, 0, 0, 0],
            read(True),
            move(3, 3),
            write(0),
            read(2, 2**53),
            move(1, flags=8),
        ):
            with self.assertRaises(ValueError):
                list(w.replay([bad], 1))
        for clock in (True, 0, -1, 2**53):
            with self.assertRaises(ValueError):
                list(w.replay(batch(), clock))
        with self.assertRaises(ValueError):
            list(w.replay([read(1, t=3), read(2, t=1)], 1))


class ActivityAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model, cls.lock = study.frozen()

    @staticmethod
    def batch(phase):
        return json.loads(w.PATHS[phase].read_bytes().splitlines()[0])

    def test_training_is_disjoint_and_no_scores_were_available(self):
        plan = study.followup()
        self.assertFalse(set(w.SPEC["train"]) & set(w.SPEC["test"]))
        self.assertFalse(set(plan["stress"]) & set(w.SPEC["train"] + w.SPEC["test"]))
        cases = study.corpus("train")
        self.assertEqual(len(cases), 128)
        self.assertTrue(all(row["alert"] is None for c in cases for row in c["windows"]))
        self.assertEqual(self.lock["folds"], 8)
        self.assertEqual(self.model["names"], w.NAMES)
        self.assertEqual(len(w.NAMES), 20)
        with self.assertRaises(ValueError):
            study.freeze()

    def test_session_proof_does_not_accept_bad_inputs(self):
        for kind in (
            "missing",
            "source",
            "inconsistent",
            "loss",
            "score",
            "when",
            "payload",
            "not_unique",
            "partial",
        ):
            session = self.batch("test")
            c = session["cases"]["tabs_ok"]
            if kind == "missing":
                del session["cases"]["sorted_short"]
            elif kind == "source":
                c["proof"]["source"] = "0" * 64
            elif kind == "inconsistent":
                c["proof"]["retained"] -= 1
            elif kind == "loss":
                session["lost"] += 1
            elif kind == "score":
                c["scores"][0][1] += 0.01
            elif kind == "when":
                c["scores"][1][3] = 0
            elif kind == "payload":
                c["pid"] = 10
            elif kind == "not_unique":
                moves = [e for e in c["events"] if e[1] == w.RENAME]
                moves[1][3] = moves[0][3]
            else:
                c["scores"].pop()
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                study.samples(session, "test", 1, self.model)

    def test_followup_requires_online_tree(self):
        for field in (4, 5):
            data = self.batch("stress")
            row = data["cases"]["strip_ok"]["scores"][0]
            row[field] = row[field] + 0.01 if field == 4 else not row[field]
            with self.assertRaises(ValueError):
                study.samples(data, "stress", 1, self.model)

    def test_equality_is_not_early_and_missing_windows_are_negative(self):
        predict = lambda v: {name: True for name in report.METHODS}
        c = dict(
            job="check", session=1, group=0, y=1, frequency=10, end=10, legacy=[], stress=False, windows=[]
        )
        self.assertEqual(report.decision(c, predict, None)["forest"], 0)
        c["windows"] = [dict(when=10, alert=True, x=[])]
        row = report.decision(c, predict, None)
        self.assertEqual((row["forest"], row["forest_timely"], row["forest_ms"]), (1, 0, 1000))

    def test_attribution_and_log_unit(self):
        original = {"alerts": {"forest": None}, "status": "unattributed"}
        self.assertIsNone(report.examined({"member": 247, "instances": []}, original, None)["combined"])
        original = {"alerts": {"forest": False}, "status": "no_gate"}
        part = {"windows": [[2, []], [3, []]], "elapsed": [1000, 2000]}
        observed = report.examined(
            {"member": 1, "instances": [part]}, original, lambda v: {name: True for name in report.METHODS}
        )
        self.assertIs(observed["combined"], True)
        self.assertEqual(observed["positive_windows"]["forest"], 2)
        first = observed["first"]["forest"]
        self.assertEqual((first["window"], first["event"], first["ms_from_first_rename"]), (1, 2, 0.1))

    def test_same_size_control_and_attempts(self):
        cases = study.corpus("test", self.model)
        self.assertEqual(report.ambiguity(cases, w.SPEC["test"])["equal_pairs"]["same_size"], 8)
        runs = load(w.RESULTS)
        self.assertEqual(runs["test"]["decisions"], 1920)
        self.assertEqual(runs["followup"]["test"]["attempts"], [2, 1, 1, 1, 1, 1, 1, 1])
        self.assertEqual(runs["reused_logs"]["unknown"], [247])
        for path, summary in [(report.TABLE, runs), (w.DATA / "activity_stress.csv", runs["followup"])]:
            with path.open(encoding="utf-8") as tab:
                rows = list(csv.DictReader(tab))
            self.assertEqual(len({(r["job"], r["session"]) for r in rows}), 128)
            for k, metrics in summary["overall"].items():
                self.assertEqual(sum(int(r[k]) for r in rows if r["loss"] == "0"), metrics["fp"])
                self.assertEqual(sum(int(r[k]) for r in rows if r["loss"] == "1"), metrics["tp"])

    def test_no_additional_scoring_on_historical_controls(self):
        _, original = report.scorer(self.model, self.lock)
        controls = report.controls(original)
        self.assertEqual(sum(r["processes"] for r in controls.values()), 400)
        self.assertEqual(sum(r["preserved"] for r in controls.values()), 244)
        self.assertFalse(any(r["additional_windows"] for r in controls.values()))


class PairedFormatting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from traceguard.activity import matched

        cls.matched = matched
        cls.model = study.frozen()[0]

    def test_exact_input_matching_and_changed_padding(self):
        cases = study.corpus("matched", self.model)
        self.matched.verify_pairs(cases)
        self.assertEqual(len(cases), 128)
        self.assertEqual(sum(r["variable"] for r in cases), 64)
        with self.assertRaises(ValueError):
            self.matched.verify_pairs(cases[:-1])
        for update in (dict(logical="0" * 64), dict(variable=not cases[0]["variable"])):
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.matched.verify_pairs([dict(cases[0], **update), *cases[1:]])

    def test_frozen_mixed_input_sets_and_unknown_log(self):
        _, lock = self.matched.candidate()
        self.assertEqual((lock["folds"], lock["processes"]), (16, 256))
        with self.assertRaises(ValueError):
            self.matched.freeze()
        summary = load(self.matched.SUMMARY)
        self.assertEqual(summary["test"]["processes"], 128)
        logs = summary["reused_logs"]["records"]
        self.assertEqual([r["member"] for r in logs if r["combined"] is None], [247])
        for method, m in summary["overall"].items():
            for field in ("tp", "fp", "fn", "tn"):
                self.assertEqual(m[field], sum(v[method][field] for v in summary["by_format"].values()))
            switches = summary["uniform_to_variable"][method]
            self.assertEqual(switches["switched"], switches["corrected"] + switches["regressed"])

    def test_changed_mixed_score_fails(self):
        session = ActivityAudit.batch("matched")
        case = session["cases"]["reference_short"]
        case["scores"][0][4] += 0.01
        with self.assertRaises(ValueError):
            study.samples(session, "matched", 1, self.model)


class PublicActivityComparison(unittest.TestCase):
    def test_decisions_are_paired_by_process_and_partitioned_by_format(self):
        from traceguard.early.page import activity_overview

        data = activity_overview()
        self.assertEqual(
            (data["known"], data["unknown"], data["original"], data["both"]), (30, [247], 16, 22)
        )
        self.assertEqual(sum(log["windows"] for log in data["logs"]), 143425)
        self.assertIsNone(next(log for log in data["logs"] if log["member"] == 162)["first"]["mixed"])
        decisions = data["decisions"]
        self.assertEqual(decisions["matched"]["peak"], dict(both=76, forest=21, other=12, neither=19))
        for key in ("peak", "volume", "tree2"):
            for name in ("first", "stress", "matched"):
                self.assertEqual(sum(decisions[name][key].values()), 128)
            for outcome, total in decisions["matched"][key].items():
                self.assertEqual(total, sum(decisions[fmt][key][outcome] for fmt in ("uniform", "variable")))

    def test_wrong_aggregate_cannot_be_mixed_with_the_published_decisions(self):
        from traceguard.early.page import activity_decisions, activity_overview

        phases = activity_overview()["phases"]
        phases["variable"]["peak"]["fp"] += 1
        with self.assertRaisesRegex(ValueError, "summary disagree"):
            activity_decisions(phases)

    def test_repeated_process_and_missing_vote_in_downloadable_csv(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from traceguard.early import page

        with TemporaryDirectory() as d:
            path = Path(d) / "changed.csv"
            with page.STRESS_CSV.open(encoding="utf-8", newline="") as stream:
                rows = list(csv.DictReader(stream))
            for bad, reason in (
                ([*rows, rows[0]], "Repeated activity"),
                ([dict(rows[0], peak=""), *rows[1:]], "Invalid activity"),
            ):
                with path.open("w", encoding="utf-8", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=rows[0].keys())
                    writer.writeheader()
                    writer.writerows(bad)
                with patch.object(page, "STRESS_CSV", path), self.assertRaisesRegex(ValueError, reason):
                    page.activity_overview()


class RepeatedActivityTraining(unittest.TestCase):
    def test_vote_drift_is_never_allowed_on_held_out_data_or_for_processes(self):
        from traceguard.activity.matched import decision_differences

        def model(limit):
            return {"threshold": 0.5, "trees": [[[0, limit, 1, 2], [0.0], [1.0]]]}

        case = dict(session=1, job="demo", windows=[{"x": [0.5]}, {"x": [1.0]}])
        pair = (model(0.6), model(0.4))
        self.assertEqual(
            decision_differences(*pair, [case], held_out=False),
            [dict(session=1, job="demo", windows=[1])],
        )
        with self.assertRaisesRegex(ValueError, "held-out window"):
            decision_differences(*pair, [case], held_out=True)
        case["windows"].pop()
        with self.assertRaisesRegex(ValueError, "process decision"):
            decision_differences(*pair, [case], held_out=False)

    def test_unchanged_scores_cannot_hide_a_different_model_or_threshold(self):
        from unittest.mock import patch
        from traceguard.activity import matched

        reference, lock = matched.candidate()
        meta = {k: v for k, v in lock.items() if k != "model_sha256"}
        # Predictions are identical, but this unrecorded permutation is a different serialized model.
        modified = dict(reference, trees=list(reversed(reference["trees"])))
        with (
            patch.object(matched, "fit", return_value=(modified, meta, [])),
            patch.object(matched, "corpus", return_value=[]),
            patch("builtins.print"),
        ):
            with self.assertRaisesRegex(ValueError, "Unrecognized mixed forest"):
                matched.refit(reference, lock, [], False)
            with self.assertRaisesRegex(ValueError, "parameters differ"):
                matched.refit(reference, lock, [], True)
            meta["thresholds"] = dict(meta["thresholds"], forest=0.1)
            with self.assertRaisesRegex(ValueError, "thresholds"):
                matched.refit(reference, lock, [], False)

    def test_recorded_replication_is_tied_to_the_frozen_training_inputs(self):
        from traceguard.activity import matched

        profile = load(matched.REFIT_X64)
        _, lock = matched.candidate()
        self.assertEqual(profile["reference_freeze_sha256"], matched.digest(matched.MIX_LOCK))
        self.assertNotEqual(profile["refit_sha256"], lock["model_sha256"])
        self.assertEqual(profile["changed_trees"], [88])
        self.assertEqual(profile["oof"]["forest"], dict(tp=107, fp=34))
        self.assertEqual(lock["oof"]["forest"], dict(tp=107, fp=33))
        for rule in ("peak", "volume"):
            self.assertEqual(lock["oof"][rule], profile["oof"][rule])
