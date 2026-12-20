"""Data-only replay tests with small synthetic record fragments. No external files or network."""

import contextlib
from collections import Counter
import io
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from zipfile import ZipFile, ZIP_DEFLATED

from traceguard import reprod
from traceguard import reprod_input as pml
from traceguard.native_suite import load


def packed_string(s, pad=0):
    text = s.encode("utf-16le")
    return struct.pack("<H", len(text) // 2) + bytes(pad) + text


def rename_detail(src, dst, duplicate=None):
    text = ("\\??\\" + dst).encode("utf-16le")
    return (
        bytes(64)
        + packed_string(src, 2)
        + bytes(16)
        + struct.pack("<I", len(text))
        + text
        + bytes(4)
        + packed_string(duplicate if duplicate is not None else dst)
    )


class RecordAdapter(unittest.TestCase):
    def test_offsets_cross_four_gib_in_both_directions(self):
        bound = 2**32
        expected = [936, bound + 200, bound - 400, bound + 400]
        table = b"".join(x.to_bytes(5, "little") for x in expected)
        self.assertEqual(list(pml.offsets(table, 4, 936, bound + 452)), expected)
        for bad in (table[:-1], table + b"\0", bytes(5) + table[5:], table[:-1] + b"\x02"):
            with self.assertRaises(ValueError):
                list(pml.offsets(bad, 4, 936, bound + 452))
        with self.assertRaises(ValueError):
            list(pml.offsets(table, 4, 936, bound + 451))

    def test_short_name_only_when_identifier_assignment_is_invariant(self):
        src = r"c:\test\original.txt"
        dst = r"c:\path\documents\copy.txt"
        raw = r"c:\path\docume~1\copy.txt"
        aliases = Counter()
        self.assertEqual(pml.rename_target(rename_detail(src, raw, dst), src, aliases), dst)
        mapping = {src: 1, dst: 2}
        records = [[0, pml.RENAME, 1, 2, 0, 0]]
        self.assertTrue(pml.unambiguous_targets(aliases, mapping, records))
        self.assertFalse(pml.unambiguous_targets(aliases, {**mapping, raw: 3}, records))
        self.assertFalse(pml.unambiguous_targets(aliases, mapping, records + [[1, pml.READ, 2, 0, 1, 0]]))
        for invalid in ("d" + dst[1:], dst + "x", dst.replace("doc", "abc"), dst.replace("path", "..")):
            with self.assertRaises(ValueError):
                pml.rename_target(rename_detail(src, raw, invalid), src, Counter())

    def test_requires_matching_normalized_destinations(self):
        src = r"C:\test\вход.txt"
        dst = src + ".md"
        self.assertEqual(pml.rename_target(rename_detail(src, dst), src), dst.lower())
        for data in (rename_detail(src, dst, src), rename_detail(src, dst)[:-2], rename_detail(src, src)):
            with self.assertRaises(ValueError):
                pml.rename_target(data, src)

    def test_ascii_and_utf16_paths(self):
        self.assertEqual(pml.detail_string(struct.pack("<H", 0x8002) + b"gi", 0, 0), ("gi", 4))
        self.assertEqual(pml.detail_string(packed_string("Щ", 2), 0, 2), ("Щ", 6))
        self.assertIsNone(pml.local("file.txt"))
        self.assertIsNone(pml.local("\\\\host\\share"))
        self.assertEqual(pml.local("\\??\\C:\\X.TXT"), "c:\\x.txt")

    def test_adjacent_compact_name_is_verified(self):
        src, dst = r"C:\test\source", r"C:\test\output.txt"
        prefix = rename_detail(src, dst)[: -(len(packed_string(dst)) + 4)]
        compact = struct.pack("<H", len(dst) | 0x8000) + dst.encode("ascii")
        for data in (prefix + compact, prefix + packed_string(dst) + bytes(4)):
            self.assertEqual(pml.rename_target(data, src), dst.lower())
        for data in (prefix + compact[:-2], prefix + packed_string("C:\\other")):
            with self.assertRaises(ValueError):
                pml.rename_target(data, src)

    def test_all_users_requires_three_consistent_paths(self):
        src = r"C:\ProgramData\test\one.txt"
        dst = src + ".md"
        alias = r"C:\Users\All Users\test\one.txt.md"
        counts = Counter()
        self.assertEqual(pml.rename_target(rename_detail(src, alias, dst), src, counts), dst.lower())
        for raw, target in (
            (alias, dst + ".other"),
            ("D" + alias[1:], dst),
            (alias, alias.replace("All Users", "Other")),
            (alias.replace("test", "other"), dst.replace("test", "other")),
            (alias.replace("test", ".."), dst.replace("test", "..")),
        ):
            with self.assertRaises(ValueError):
                pml.rename_target(rename_detail(src, raw, target), src, counts)
        self.assertEqual(counts["all_users"], 1)

    def test_only_extension_relations_are_exported(self):
        self.assertEqual(pml.relations("a.txt", "a.txt.md"), 3)
        self.assertEqual(pml.relations("a.txt.tmp", "a.txt"), 5)
        self.assertEqual(pml.relations("a.txt", "a.csv"), 1)
        self.assertEqual(pml.relations("a.txt", "b.txt"), 0)

    def test_completion_and_length_from_event(self):
        header = (12, 0, 3, 23, 0, 0, 51, 1000, 0, 0, 0, 68, 0)
        data = bytes(120)
        record = SimpleNamespace(path="C:\\test.txt", details={"Length": 812})
        reader = SimpleNamespace(get_event_at_offset=lambda pos: record)
        self.assertEqual(
            pml.decode_event(reader, data, 0, header), (1051, pml.READ, "c:\\test.txt", None, 812, 0)
        )
        self.assertIsNone(pml.decode_event(reader, data, 0, header[:8] + (1,) + header[9:]))

    def test_existing_open_is_not_a_create(self):
        header = (12, 0, 3, 20, 0, 0, 51, 1000, 0, 0, 0, 68, 0)
        record = SimpleNamespace(path="C:\\test.txt", details={"OpenResult": "Opened"})
        reader = SimpleNamespace(get_event_at_offset=lambda pos: record)
        self.assertIsNone(pml.decode_event(reader, bytes(120), 0, header))
        record.details["OpenResult"] = "Created"
        self.assertEqual(pml.decode_event(reader, bytes(120), 0, header)[1], pml.CREATE)
        record.details["OpenResult"] = "<unknown>"
        with self.assertRaises(ValueError):
            pml.decode_event(reader, bytes(120), 0, header)

    def test_only_confirmed_dispositions_contribute(self):
        header = (12, 0, 3, 26, 0, 0, 51, 1000, 0, 0, 0, 68, 0)
        buf = bytearray(120)
        buf[52] = 13
        record = SimpleNamespace(path="C:\\test.txt", details={"Delete": "False"})
        reader = SimpleNamespace(get_event_at_offset=lambda pos: record)
        self.assertIsNone(pml.decode_event(reader, buf, 0, header))
        record.details["Delete"] = "True"
        self.assertEqual(pml.decode_event(reader, buf, 0, header)[1], pml.DELETE)
        buf[52] = 11
        self.assertIsNone(pml.decode_event(reader, buf, 0, header))

    def test_unrelated_archive_members_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for names in (["notes.txt"], ["../" + "a" * 64 + ".pml"], ["a" * 64 + ".pml", "other"]):
                path = Path(tmp) / "logs.zip"
                with ZipFile(path, "w", compression=ZIP_DEFLATED) as z:
                    for name in names:
                        z.writestr(name, b"example")
                with self.assertRaises(ValueError):
                    pml.read_recording(path)


class ExternalEvidence(unittest.TestCase):
    def test_log_selection_rejects_reordering_and_modified_metadata(self):
        plan, manifest = load(reprod.PLAN), load(reprod.MANIFEST)
        reprod.check_selection(plan, manifest)
        with self.assertRaises(ValueError):
            reprod.check_selection(dict(plan, members=plan["members"][::-1]), manifest)
        manifest["logs"][0]["bytes"] += 1
        with self.assertRaises(ValueError):
            reprod.check_selection(plan, manifest)

    def test_no_gate_is_a_negative_and_missing_evidence_is_unknown(self):
        row = dict(observed=2, all_users=0, operations=[0, 1, 1, 0, 0], missing=[], windows=[])
        a = reprod.evaluate_instance(row, {}, 0.35)
        self.assertEqual(a["status"], "no_gate")
        self.assertEqual(a["positives"]["forest"], 0)
        b = reprod.evaluate_instance(dict(row, missing=[[26, "ValueError", 1]]), {}, 0.35)
        self.assertEqual(b["status"], "incomplete")
        self.assertIsNone(b["positives"]["forest"])

    def test_fixed_recordings_and_no_double_counting_instances(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = reprod.check()
        self.assertEqual([r["member"] for r in result["records"]], load(reprod.PLAN)["members"])
        self.assertEqual(result["logs"], 6)
        for k, total in result["alerts"].items():
            self.assertLessEqual(total, result["complete_logs"])
            self.assertEqual(total, sum(r["alerts"][k] is True for r in result["records"]))
        self.assertEqual(result["alerts"], {"previous": 4, "forest": 5, "volume": 5})
        self.assertEqual((result["instances"], result["complete_instances"]), (8, 8))
        self.assertEqual((result["scored_instances"], result["windows"]), (5, 15813))
        notes = (reprod.DATA.parent / "docs/reprod.md").read_text(encoding="utf-8")
        for r in result["records"]:
            instances = r["instances"]
            values = [
                r["member"],
                len(instances),
                sum(p["operations"][3] for p in instances),
                sum(p["windows"] for p in instances),
                *(sum(p["positives"][m] for p in instances) for m in ("previous", "forest", "volume")),
            ]
            self.assertIn("| " + " | ".join(f"{n:,}".replace(",", " ") for n in values) + " |", notes)

    def test_public_features_do_not_contain_process_identifiers_or_paths(self):
        for line in reprod.VECTORS.read_text(encoding="utf-8").splitlines():
            record = reprod.json.loads(line)
            self.assertEqual(set(record), {"member", "sha256", "instances"})
            for proc in record["instances"]:
                self.assertEqual(set(proc), {"observed", "operations", "missing", "windows", "all_users"})
                for index, x, v in proc["windows"]:
                    self.assertTrue(all(type(a) in (float, int) for a in [index, *x, *v]))

    def test_process_with_unresolved_fields_cannot_produce_a_score(self):
        record = dict(
            observed=10,
            all_users=0,
            operations=[0, 1, 1, 1, 0],
            missing=[[26, "ValueError", 1]],
            windows=[[2, [], []]],
        )
        with self.assertRaises(ValueError):
            reprod.evaluate_instance(record, {}, 0.35)


if __name__ == "__main__":
    unittest.main()
