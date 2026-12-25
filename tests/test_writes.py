"""The independent observer must not depend on names, moves, or future operations."""

import copy
import unittest

from traceguard.context import writes, write_study
from traceguard.context.features import CREATE, READ, WRITE, RENAME, DELETE


def op(t, k, kind=WRITE, n=20):
    return [t, kind, k, 0, n, 0]


class WriteBatches(unittest.TestCase):
    def collect(self, events, frequency=100):
        return list(writes.replay(events, frequency))

    def test_exact_time_boundary_and_nonoverlapping_batches(self):
        start = [op(0, k) for k in range(1, 8)]
        self.assertEqual(self.collect(start + [op(101, 8)]), [])
        events = start + [op(100, 8)]
        self.assertEqual(self.collect(events), [(7, [0] * 7)])
        extra = [op(101, k) for k in range(1, 9)]
        self.assertEqual([i for i, _ in self.collect(events + extra)], [7, 15])

    def test_duplicates_zero_writes_and_initial_fills(self):
        self.assertFalse(self.collect([op(i, 1) for i in range(25)]))
        self.assertFalse(self.collect([op(i, i + 1, n=0) for i in range(20)]))
        events = []
        for k in range(1, 11):
            events.extend((op(k, k, CREATE, 0), op(k, k), op(k, k)))
        self.assertFalse(self.collect(events))
        self.assertEqual(len(self.collect(events + [op(20, k) for k in range(1, 9)])), 1)

    def test_read_totals_ignore_other_operations_and_future_events(self):
        events = []
        for k in range(1, 9):
            events.extend([op(k, k, READ, 10), op(k, k, READ, 30), op(k, k)])
        expected = [1, 0, 1, 0, 0.5, 0, 0.5]
        self.assertEqual(self.collect(events), [(23, expected)])
        changes = [[0, RENAME, 1, 2, 0, 3], [0, 6, 0, 0, 0, 0]]
        self.assertEqual(self.collect(changes + events + [op(10, 8, READ, 100)]), [(25, expected)])

    def test_lost_read_and_recreated_path_are_not_reused(self):
        writes_only = [op(1, k) for k in range(1, 8)]
        for kind in (CREATE, DELETE):
            events = writes_only + [op(1, 1, kind, 0), op(1, 8)]
            self.assertFalse(self.collect(events))
        stale = [op(0, 1, READ, 10)] + [op(101, k) for k in range(1, 9)]
        self.assertEqual(self.collect(stale)[0][1], [0] * 7)
        capped = [op(0, 1, READ, 10)] + [op(0, 22, READ, 1)] * 1024 + writes_only + [op(1, 8)]
        self.assertEqual(self.collect(capped)[0][1], [0] * 7)

    def test_invalid_clock_or_event(self):
        for events in ([op(2, 1), op(1, 2)], [op(-1, 1)], [op(0, 0)], [op(0, 1, n=-1)], [op(0, 1, 7)], [[]]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                self.collect(events)
        with self.assertRaises(ValueError):
            self.collect([], 0)

    def test_no_alert_and_zero_are_distinct(self):
        model = writes.frozen()
        self.assertEqual(write_study.first([], model), (None, None))
        self.assertEqual(write_study.first([(0, [0] * 7)], model), (0, 0))

    def test_unseen_windows_transformations_and_ordinary_controls(self):
        model = writes.frozen()
        d = write_study.windows(write_study.LIVE, model)
        self.assertEqual(d["counts"]["batches"], 240)
        self.assertEqual(d["counts"]["timely"], 26)
        self.assertEqual(d["counts"]["loss"], dict(n=48, prior=0, forest=32, rule=32, union=32))
        self.assertEqual(d["counts"]["normal"], dict(n=48, prior=0, forest=8, rule=8, union=8))
        self.assertEqual({r["job"] for r in d["rows"] if not r["y"] and r["forest"]}, {"inline_keys"})
        self.assertTrue(all(r["forest"] == r["rule"] for r in d["rows"]))
        controls = write_study.windows(write_study.BENIGN, model)
        self.assertEqual(controls["counts"]["normal"], dict(n=88, prior=24, forest=16, rule=16, union=24))

    def test_evidence_tampering_is_rejected(self):
        session = next(write_study.lines(write_study.LIVE))
        model = writes.frozen()
        job = write_study.SPEC["pairs"][0][0]
        for field in ("clock", "missing", "outcome", "move", "score"):
            c = copy.deepcopy(session["cases"][job])
            if field == "clock":
                c["scores"][0][-1] = 0
            elif field == "missing":
                c["scores"].pop()
            elif field == "outcome":
                c["preserved"] = 0
            elif field == "move":
                c["events"][-1][1] = RENAME
            else:
                c["scores"][0][2] = not c["scores"][0][2]
            with self.subTest(field=field), self.assertRaises(ValueError):
                write_study.verify_case(c, job, 1, session["frequency"], model, (0, 0))

    def test_external_unknown_and_sparse_instances(self):
        data = write_study.external(writes.frozen())
        self.assertEqual(data["extension"]["unknown"], [247])
        self.assertEqual(data["extension"]["added"], [134])
        self.assertEqual(data["holdout"]["counts"]["union"], 6)
        last = data["validation"]
        self.assertEqual(last["counts"], dict(prior=8, forest=9, rule=9, union=9))
        self.assertEqual(last["added"], [59])
        self.assertEqual(last["missed"], [47, 89, 313])
        for r in last["rows"]:
            if r["member"] in last["missed"]:
                self.assertTrue(all(v["paths"] < 8 and v["batches"] == 0 for v in r["instances"]))
