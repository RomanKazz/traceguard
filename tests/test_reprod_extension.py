"""Small offline checks for the follow-up cohort and its coverage conventions."""

import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from http.client import IncompleteRead

from traceguard import reprod as pilot
from traceguard import reprod_catalog as catalog
from traceguard import reprod_extension as follow
from traceguard import reprod_input as adapter
from traceguard.native_suite import load


class SplitVolumes(unittest.TestCase):
    def setUp(self):
        display = patch("builtins.print")
        display.start()
        self.addCleanup(display.stop)

    def test_metadata_request_is_bounded_even_if_server_ignores_range(self):
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b"x" * (catalog.SUMMARY_BYTES + 1))):
            with self.assertRaises(ValueError):
                catalog.get("summary.csv", catalog.SUMMARY_BYTES)
        fake = io.BytesIO(b"xxxx")
        fake.status, fake.headers = 200, {}
        with patch("urllib.request.urlopen", return_value=fake), self.assertRaises(ValueError):
            catalog.get("pmls_split.zip", catalog.TAIL_BYTES, adapter.FINAL_BYTES - catalog.TAIL_BYTES)
        with self.assertRaises(ValueError):
            catalog.verify(b"summary", b"tail", [])
        with self.assertRaises(ValueError):
            list(catalog.entries(b"invalid"))

    def test_exact_boundaries_and_tail(self):
        full, last = adapter.PART_BYTES, adapter.FINAL_BYTES
        self.assertEqual(list(adapter.ranges(3, full - 2, 2)), [(3, full - 2, full - 1, full)])
        self.assertEqual(
            list(adapter.ranges(11, full - 2, 5)),
            [(11, full - 2, full - 1, full), (12, 0, 2, last)],
        )
        for triplet in (
            (12, last - 1, 2),
            (13, 0, 2),
            (-1, 0, 1),
            (2, full, 2),
            (0, 5, 0),
            (0, 0, adapter.MAX_LOG_BYTES),
            (False, 1, 1),
        ):
            with self.subTest(case=triplet), self.assertRaises(ValueError):
                list(adapter.ranges(*triplet))

    def test_fetch_publishes_only_a_complete_matching_archive(self):
        full = adapter.PART_BYTES
        entry = dict(
            member=5, volume=1, offset=full - 2, bytes=5, sha256=hashlib.sha256(b"12345").hexdigest()
        )

        def response(request, timeout):
            left, right = map(int, request.get_header("Range")[6:].split("-"))
            f = io.BytesIO(b"12" if left else b"345")
            f.status = 206
            f.headers = {"Content-Range": f"bytes {left}-{right}/{full}"}
            return f

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("urllib.request.urlopen", side_effect=response) as url,
        ):
            dest = Path(tmp) / "trace-5.zip"
            with self.assertRaises(ValueError):
                adapter.fetch_archive(dict(entry, sha256="0" * 64), Path(tmp))
            self.assertFalse(dest.exists())
            adapter.fetch_archive(entry, Path(tmp))
            self.assertEqual(dest.read_bytes(), b"12345")
            self.assertEqual(adapter.fetch_archive(entry, Path(tmp)), dest)
            self.assertEqual(url.call_count, 4)
            dest.write_bytes(b"abcde")
            with self.assertRaises(ValueError):
                adapter.fetch_archive(entry, Path(tmp))

    def test_disconnected_range_continues_at_next_unread_byte(self):
        class Broken(io.BytesIO):
            def read(self, size):
                if self.tell():
                    raise ConnectionResetError()
                return super().read(2)

        first = Broken(b"ab")
        second = io.BytesIO(b"cd")
        for stream, start in [(first, 30), (second, 32)]:
            stream.status = 206
            stream.headers = {"Content-Range": f"bytes {start}-33/100"}
        destination = io.BytesIO()
        with patch("urllib.request.urlopen", side_effect=[first, second]) as get, patch("time.sleep"):
            adapter.receive_range(destination, "https://zenodo.org/", 30, 33, 100)
        self.assertEqual(destination.getvalue(), b"abcd")
        self.assertEqual(
            [x.args[0].get_header("Range") for x in get.call_args_list], ["bytes=30-33", "bytes=32-33"]
        )

    def test_truncated_response_and_connection_timeout_resume_without_duplicate_bytes(self):
        first, rest = io.BytesIO(b"x"), io.BytesIO(b"yz")
        for stream, start in ((first, 6), (rest, 7)):
            stream.status = 206
            stream.headers = {"Content-Range": f"bytes {start}-8/100"}
        destination = io.BytesIO()
        attempts = [first, URLError(TimeoutError()), rest]
        with patch("urllib.request.urlopen", side_effect=attempts) as get, patch("time.sleep"):
            adapter.receive_range(destination, "https://zenodo.org/", 6, 8, 100)
        self.assertEqual(destination.getvalue(), b"xyz")
        self.assertEqual(
            [x.args[0].get_header("Range") for x in get.call_args_list],
            ["bytes=6-8", "bytes=7-8", "bytes=7-8"],
        )

    def test_retry_limit_and_no_retry_on_http_error(self):
        def empty(*args, **kwargs):
            stream = io.BytesIO()
            stream.status = 206
            stream.headers = {"Content-Range": "bytes 0-3/100"}
            return stream

        with patch("urllib.request.urlopen", side_effect=empty) as get, patch("time.sleep") as wait:
            with self.assertRaises(IncompleteRead):
                adapter.receive_range(io.BytesIO(), "https://zenodo.org/", 0, 3, 100)
            self.assertEqual(get.call_count, 4)
            self.assertEqual(wait.call_count, 3)
        with tempfile.TemporaryDirectory() as tmp:
            first = io.BytesIO(b"abc")
            first.status = 206
            first.headers = {"Content-Range": f"bytes 0-3/{adapter.PART_BYTES}"}
            entry = dict(member=1, volume=0, offset=0, bytes=4, sha256=hashlib.sha256(b"abcd").hexdigest())
            responses = [first, TimeoutError(), TimeoutError(), TimeoutError()]
            with patch("urllib.request.urlopen", side_effect=responses), patch("time.sleep"):
                with self.assertRaises(TimeoutError):
                    adapter.fetch_archive(entry, Path(tmp))
            self.assertEqual(list(Path(tmp).iterdir()), [])

        blocked = HTTPError("https://zenodo.org/", 429, "Too Many Requests", {}, None)
        with patch("urllib.request.urlopen", side_effect=blocked) as get, self.assertRaises(HTTPError):
            adapter.receive_range(io.BytesIO(), "https://zenodo.org/", 0, 3, 100)
        get.assert_called_once()

    def test_no_partial_data_on_network_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            for status, value, data in (
                (200, "bytes 0-3/10737418240", b"abcd"),
                (206, "bytes 1-4/10737418240", b"abcd"),
            ):
                stream = io.BytesIO(data)
                stream.status = status
                stream.headers = {"Content-Range": value}
                with patch("urllib.request.urlopen", return_value=stream), self.assertRaises(ValueError):
                    adapter.fetch_archive(
                        dict(member=1, volume=0, offset=0, bytes=4, sha256=hashlib.sha256(data).hexdigest()),
                        Path(tmp),
                    )
                self.assertEqual(list(Path(tmp).iterdir()), [])


class Coverage(unittest.TestCase):
    def test_interrupted_series_preserves_the_original_denominators(self):
        rows, plan, manifest = follow.inputs()
        self.assertEqual(len(rows), 31)
        self.assertEqual(plan["members"], load(follow.PLAN)["members"][:31])
        self.assertEqual(sum(r["bytes"] for r in rows), 10_624_509_405)
        self.assertEqual(sum(r["pml_bytes"] for r in manifest["logs"]), 118_179_516_701)
        main, extra = load(follow.RESULTS), load(follow.EXTRA_RESULTS)
        self.assertEqual((main["instances"], main["windows"]), (37, 196999))
        self.assertEqual(main["alerts"], dict(previous=15, forest=16, volume=16))
        self.assertEqual(
            extra["overall"]["alerts"], dict(forest=16, volume=16, candidate=15, volume_refit=11)
        )
        self.assertEqual(main["overall"]["evaluable"], 30)
        self.assertEqual(main["overall"]["no_gate"], 14)
        self.assertEqual(main["coverage"]["checkpoint"]["evaluable"], 22)
        self.assertEqual(main["coverage"]["checkpoint"]["alerts"], dict(previous=10, forest=11, volume=11))
        self.assertEqual(main["coverage"]["additional"]["alerts"], dict(previous=5, forest=5, volume=5))
        self.assertEqual(main["coverage"]["selected"]["possible_alerts"]["forest"], [16, 75])
        with follow.TABLE.open(encoding="ascii", newline="") as stream:
            lines = list(csv.DictReader(stream))
        self.assertEqual([int(r["member"]) for r in lines], load(follow.PLAN)["members"])
        self.assertEqual([int(r["member"]) for r in lines if r["status"] == "unattributed"], [247])
        self.assertEqual(
            [int(r["member"]) for r in lines if r["status"] == "unavailable"],
            load(follow.CAPTURE)["unavailable"],
        )
        self.assertTrue(
            all(
                not r[k]
                for r in lines
                if r["status"] in ("unavailable", "unattributed")
                for k in follow.METHODS
            )
        )
        self.assertTrue(all(r[k] == "0" for r in lines if r["status"] == "no_gate" for k in follow.METHODS))

    def test_gzip_has_one_numeric_record_per_available_log(self):
        rows, plan, manifest = follow.inputs()
        total = 0
        with gzip.open(follow.VECTORS, "rb") as stream:
            for entry in manifest["logs"]:
                record = json.loads(stream.readline())
                self.assertEqual(set(record), {"sha256", "member", "instances"})
                self.assertEqual(record["member"], entry["member"])
                self.assertEqual(record["sha256"], entry["sha256"])
                for proc in record["instances"]:
                    self.assertEqual(set(proc), {"observed", "operations", "all_users", "missing", "windows"})
                    self.assertEqual(proc["missing"], [])
                    total += len(proc["windows"])
            self.assertEqual(stream.read(1), b"")
        self.assertEqual(total, 196_999)

    def test_synthetic_secondary_check_keeps_unknown_and_no_gate(self):
        model = dict(trees=[[[0, 0.5, 1, 2], [0.2], [0.7]]], threshold=0.6)
        lines, records = [], []
        for i, status in enumerate(("scored", "no_gate", "unattributed", "incomplete"), 1):
            valid = status in ("scored", "no_gate")
            anchored = dict(forest=False if valid else None, volume=bool(i == 1) if valid else None)
            rows = [[0, [], [1, 0, 0, 1, 0, 1, 0, 0, 0, 0.5]]] if i == 1 else []
            lines.append(dict(member=i, instances=[] if i == 3 else [dict(windows=rows)]))
            records.append(
                dict(
                    member=i,
                    status=status,
                    alerts=anchored,
                    instances=[] if i == 3 else [dict(windows=len(rows))],
                )
            )
        overall = follow.summarize(records, ("forest", "volume"))
        primary = dict(records=records, overall=overall, alerts=overall["alerts"])
        extra = follow.transfer(iter(lines), primary, model, 0.6)
        self.assertEqual(extra["overall"]["alerts"], dict(forest=0, volume=1, candidate=1, volume_refit=0))
        self.assertEqual(extra["overall"]["possible_alerts"]["candidate"], [1, 3])
        self.assertEqual(extra["paired"]["volume_vs_volume_refit"]["first_only"], 1)
        self.assertEqual(extra["records"][0]["decision_sha256"], hashlib.sha256(bytes([1])).hexdigest())
        self.assertEqual([r["alerts"]["candidate"] for r in extra["records"]], [True, False, None, None])
        with self.assertRaises(ValueError):
            follow.transfer(iter(lines[:-1]), primary, model, 0.6)

    def test_overlapping_archives_or_duplicate_data_are_rejected(self):
        rows = [dict(member=i, bytes=20, volume=0) for i in [3, 5]]
        logs = [dict(r, pml_bytes=90, sha256=str(i) * 64, offset=50 * i) for i, r in enumerate(rows)]
        follow.validate_manifest(rows, dict(logs=logs))
        for change in (dict(offset=19), dict(sha256=logs[0]["sha256"]), dict(pml_bytes=6 * 2**30)):
            with self.assertRaises(ValueError):
                follow.validate_manifest(rows, dict(logs=[logs[0], dict(logs[1], **change)]))

    def test_selection_is_exact_complement_in_fixed_order(self):
        plan, first, manifest = load(follow.PLAN), load(pilot.PLAN), load(pilot.MANIFEST)
        rows = follow.cohort(plan, first, manifest)
        self.assertEqual(len(rows), 89)
        self.assertEqual(sum(r["bytes"] for r in rows), 30_564_201_851)
        self.assertFalse(set(first["members"]) & set(plan["members"]))
        flags = follow.density_flags()
        self.assertEqual(sum(flags[n] == "1" for n in plan["members"]), 77)
        for override in (dict(members=plan["members"][::-1]), dict(seed="changed"), dict(frozen_sha256={})):
            with self.assertRaises(ValueError):
                follow.cohort(dict(plan, **override), first, manifest)

    def test_globally_incomplete_log_cannot_contribute_a_positive(self):
        empty = dict(observed=2, all_users=0, operations=[0, 1, 1, 0, 0], missing=[], windows=[])
        missing = dict(empty, missing=[[26, "ValueError", 1]])
        original = load(pilot.PLAN)
        plan = dict(original, members=[1, 2, 3])
        logs = [dict(member=k, sha256=str(k) * 64) for k in plan["members"]]
        parts = [dict(a, instances=v) for a, v in zip(logs, ([empty], [], [empty, missing]))]
        result = follow.assemble(
            iter(parts),
            plan,
            dict(logs=logs),
            [dict(a, new_files=1) for a in logs],
            {x: "1" for x in plan["members"]},
        )
        rows = result["records"]
        self.assertEqual([r["status"] for r in rows], ["no_gate", "unattributed", "incomplete"])
        self.assertEqual([r["alerts"]["forest"] for r in rows], [False, None, None])
        summary = follow.summarize(rows)
        self.assertEqual(summary["evaluable"], 1)
        self.assertEqual(summary["possible_alerts"]["forest"], [0, 2])
        self.assertEqual(follow.paired(rows)["previous_vs_forest"]["neither"], 1)
        self.assertTrue(follow.table(rows).decode("ascii").splitlines()[-1].endswith("incomplete,,,"))
        for bad in (parts[:-1], [*parts, parts[-1]], parts[::-1]):
            with self.assertRaises(ValueError):
                pilot.analyze(iter(bad), plan, dict(logs=logs))

    def test_pair_counts_include_disagreements_in_both_directions(self):
        rows = [
            dict(status="scored", alerts=dict(previous=x, forest=y, volume=y))
            for x, y in ((True, True), (False, True), (True, False), (False, True), (False, False))
        ]
        tab = follow.paired(rows)
        self.assertEqual(tab["previous_vs_forest"], dict(both=1, first_only=1, second_only=2, neither=1))
        self.assertEqual(tab["forest_vs_volume"], dict(both=3, first_only=0, second_only=0, neither=2))
        self.assertEqual(follow.summarize(rows)["alerts"], dict(previous=2, forest=3, volume=3))


if __name__ == "__main__":
    unittest.main()
