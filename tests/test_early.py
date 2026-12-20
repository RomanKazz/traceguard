"""Boundary, corruption and causal checks on portable, non-sensitive fixtures."""

import hashlib
import unittest

from traceguard.early import metrics, public, replay
from traceguard.native_suite import load


def action(tick, op, path):
    return dict(tick=tick, op=op, path=path, target=path + ".new" if op == "rename" else None)


def pair(tick, path):
    return [action(tick, "write", path), action(tick + 1, "rename", path)]


class RollingHistory(unittest.TestCase):
    def test_two_distinct_sources_required(self):
        same = pair(1, "x.txt") + pair(4, "x.txt")
        self.assertEqual(list(replay.candidates(same, 1000)), [])
        ((last, values),) = replay.candidates(same + pair(9, "y.txt"), 1000)
        self.assertEqual(last["tick"], 10)
        self.assertEqual(values[14:], [2, 2, 2])
        self.assertAlmostEqual(values[10], 1 / 3)

    def test_write_inside_rolling_boundary(self):
        self.assertTrue(list(replay.candidates(pair(0, "x") + pair(999, "y"), 1000)))
        self.assertFalse(list(replay.candidates(pair(0, "x") + pair(1000, "y"), 1000)))

    def test_deleted_source_is_not_a_pair(self):
        events = [action(1, "write", "a"), action(2, "delete", "a"), action(3, "rename", "a")] + pair(4, "b")
        self.assertFalse(list(replay.candidates(events, 1000)))

    def test_bounded_in_memory_even_at_equal_timestamps(self):
        events = pair(0, "x") + [action(2, "write", "z")] * 510 + pair(3, "b")
        self.assertFalse(list(replay.candidates(events, 1000)))

    def test_incomplete_user_and_ambiguous_cache_write_rejected(self):
        item = dict(action="write", process=None, status=0, ambiguous=False, done=True)
        for key, o in [
            ((12, 3, 1), item),
            ((4, -1, 1), dict(item, ambiguous=True)),
            ((4, -1, 1), dict(item, done=False)),
            ((4, -1, 1), dict(item, action="rename")),
        ]:
            with self.assertRaises(ValueError):
                replay.check_tail({key: dict(items=[o])})
        replay.check_tail({(4, -1, 1): dict(items=[item])})


class Metrics(unittest.TestCase):
    def test_strict_deadline_and_equal_threshold(self):
        row = dict(
            features=[0] * 15 + [3, 2],
            score=0.5,
            verified=False,
            alert=True,
            completed=100,
            received=102,
            decided=105,
            published=110,
        )
        actual = metrics.assess([row], [], (90, 110), 1000)
        self.assertEqual(actual["timely"], [])
        self.assertEqual(actual["alerts"], ["early", "local_raw", "suffix2"])
        self.assertEqual(actual["latency_ms"]["early"], 20)
        self.assertEqual(
            sum(actual[k] for k in ("delivery_ms", "evaluation_ms", "evidence_ms", "logging_ms")), 20
        )
        self.assertEqual(metrics.assess([row], [], (90, 111), 1000)["timely"], actual["alerts"])

    def test_verification_does_not_hide_raw_detector(self):
        x = [0] * 15 + [5, 5]
        local = [dict(features=x, score=0.9, verified=True, alert=False, published=25)]
        self.assertEqual(metrics.first_signals(local, []), {"local_raw": 25})
        local.append(dict(features=x, score=0.9, verified=False, alert=True, published=50))
        self.assertEqual(metrics.first_signals(local, [])["early"], 50)

    def test_first_signal_per_process_not_per_window(self):
        def host(t):
            return dict(receipt_qpc=t, prediction=dict(comparison=dict(forest=0.9), quality=dict(checked=1)))

        actual = metrics.assess([], [host(422), host(303)], (300, 306), 1000)
        self.assertEqual(actual["timely"], ["host", "host_checked"])
        self.assertEqual(actual["latency_ms"]["host"], 3)
        self.assertEqual(metrics.assess([], [], (10, 20), 1000)["latency_ms"], {})

    def test_sample_deviation_and_missing_data(self):
        self.assertEqual(metrics.stats([]), {"n": 0})
        self.assertIsNone(metrics.stats([2])["sd"])
        self.assertEqual(metrics.stats([1, 2, 3])["sd"], 1)


class PublicReplay(unittest.TestCase):
    def setUp(self):
        self.trees = public.model(load(public.PLAN))
        self.vector = replay.inputs(pair(0, "a") + pair(3, "b"), 1000)

    def test_float32_before_split(self):
        x = [1.000000001] + [0] * 16
        self.assertEqual(public.score([[[0, 1.0, 1, 2], [0.4], [0.9]]], x), 0.4)

    def test_non_numeric_missing_or_nonfinite(self):
        for x in ([0] * 16, [0] * 16 + [float("nan")], [0] * 16 + ["A"], [0] * 16 + [True]):
            with self.assertRaises(ValueError):
                public.score(self.trees, x)

    def test_changed_score_alert_time_or_approval(self):
        p = public.score(self.trees, self.vector)
        row = [self.vector, p, False, p >= 0.5, 50, 53, 56, 60]
        self.assertEqual(len(public.replay_rows([row], "O", self.trees)), 1)
        for i, v in [(1, p + 0.01), (2, True), (3, p < 0.5), (4, 54), (7, 55)]:
            changed = list(row)
            changed[i] = v
            with self.assertRaises(ValueError):
                public.replay_rows([changed], "O", self.trees)

    def test_file_name_and_contents_both_required(self):
        digest = hashlib.sha256(b"A" * 1048576).hexdigest()
        rows = [[True, digest] for i in range(32)]
        session = dict(cooperative={}, modes={"E": dict(saved=32, partial=0)})
        public.check_files(session, {"E": rows})
        rows[0][0] = False
        with self.assertRaises(ValueError):
            public.check_files(session, {"E": rows})
        rows[0] = [True, "0" * 64]
        with self.assertRaises(ValueError):
            public.check_files(session, {"E": rows})


if __name__ == "__main__":
    unittest.main()
