"""Checks for the independent benign challenge. No Windows, executable workloads or PML needed."""

import contextlib
import io
import json
import unittest

from traceguard.context import benign


def first_session():
    return json.loads(benign.EVENTS.read_text().splitlines()[0])


class Controls(unittest.TestCase):
    def test_all_verified_programs_are_in_the_denominator(self):
        with contextlib.redirect_stdout(io.StringIO()):
            data = benign.report()
        native = data["groups"]["native"]
        self.assertEqual((native["processes"], native["scored"], native["no_attributed_write"]), (56, 0, 16))
        conversions = data["groups"]["conversions"]
        self.assertEqual((conversions["processes"], conversions["scored"]), (32, 32))
        self.assertEqual(data["overall"]["false_alerts"], {"previous": 0, "forest": 24, "volume": 24})
        self.assertEqual(data["overall"]["processes"], 88)

    def test_same_csv_outputs_different_observation(self):
        for line in benign.EVENTS.read_text().splitlines():
            cases = json.loads(line)["cases"]
            a, b = (cases[n] for n in ("csv_atomic", "csv_staging"))
            self.assertEqual((a["program"], a["output"]), (b["program"], b["output"]))
            self.assertFalse(any(row[-1] for row in a["scores"]))
            self.assertTrue(any(row[-1] for row in b["scores"]))

    def test_rejects_missing_or_injected_observations(self):
        model, cutoffs = benign.frozen()
        for attr, bad in [("events", []), ("output", "0" * 64), ("pid", 42), ("scores", [])]:
            data = first_session()
            data["cases"]["csv_atomic"][attr] = bad
            with self.subTest(field=attr), self.assertRaises(ValueError):
                list(benign.evaluate_session(data, 1, model, cutoffs))

    def test_rejects_forged_decision_and_lost_events(self):
        model, cutoffs = benign.frozen()
        for bad in ("altered", "lost"):
            data = first_session()
            if bad == "altered":
                score = data["cases"]["csv_atomic"]["scores"][0]
                score[3] = not score[3]
            else:
                data["lost"] = 1
            with self.subTest(field=bad), self.assertRaises(ValueError):
                list(benign.evaluate_session(data, 1, model, cutoffs))

    def test_no_alarm_on_an_unobserved_process_is_not_a_negative(self):
        data = first_session()
        del data["cases"]["sort"]
        with self.assertRaises(ValueError):
            list(benign.evaluate_session(data, 1, *benign.frozen()))
