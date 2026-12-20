"""Consistency checks for the public copy, without requiring the private lab."""

import json
from pathlib import Path
import re
import unittest
from urllib.parse import unquote
from zipfile import ZipFile

from traceguard.early import page, public
from traceguard.native_suite import load

ROOT = Path(__file__).resolve().parents[1]


class PublishedEvidence(unittest.TestCase):
    def test_summary_and_session_table_are_current(self):
        page.verify()
        table = page.session_table().splitlines()
        self.assertEqual(len(table), 1 + len(load(public.PLAN)["order"]))
        self.assertEqual(len({line.split(",")[0] for line in table[1:]}), len(table) - 1)

    def test_no_paths_or_process_identifiers_in_evidence(self):
        def inspect(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    self.assertNotIn(key, {"pid", "command", "image", "path", "start_qpc", "root", "group"})
                    inspect(child)
            elif isinstance(value, list):
                for child in value:
                    inspect(child)
            elif isinstance(value, str):
                # The only textual values in these numerical examples are content hashes.
                self.assertRegex(value, r"^[0-9a-f]{64}$")

        with public.EVIDENCE.open(encoding="utf-8") as source:
            for line in source:
                inspect(json.loads(line))
        inspect(load(public.TRAIN)["rows"])

    def test_baseline_claim_is_on_identical_process_runs(self):
        data = load(public.RESULT)
        records = [case for session in data["sessions"] for case in session["cases"].values()]
        self.assertEqual(len(records), 156)
        for record in records:
            self.assertEqual("early" in record["alerts"], "suffix2" in record["alerts"])
            if "latency_ms" in record:
                self.assertEqual(record["latency_ms"]["early"], record["latency_ms"]["suffix2"])

    def test_markdown_links_refer_to_included_files(self):
        for doc in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md"), ROOT / "report/README.md"]:
            for href in re.findall(r"\]\(([^ )]+)", doc.read_text(encoding="utf-8")):
                if href.startswith(("http://", "https://", "#")):
                    continue
                path = (doc.parent / unquote(href.split("#", 1)[0])).resolve()
                self.assertTrue(path.is_file() or path.is_dir(), f"{doc.name}: {href}")
                self.assertNotIn(path.relative_to(ROOT).parts[0], {"recordings", "output", ".tools", "tmp"})

    def test_defence_artifacts(self):
        self.assertTrue((ROOT / "report/brief-report.pdf").read_bytes().startswith(b"%PDF-"))
        with ZipFile(ROOT / "presentation/TraceGuard.pptx") as deck:
            self.assertIsNone(deck.testzip())
            for kind, prefix in (("slides", "slide"), ("notesSlides", "notesSlide")):
                files = [s for s in deck.namelist() if re.fullmatch(rf"ppt/{kind}/{prefix}\d+\.xml", s)]
                self.assertEqual(len(files), 7)
            self.assertTrue(
                any(f.startswith("ppt/embeddings/") and f.endswith(".xlsx") for f in deck.namelist())
            )
            for name in deck.namelist():
                if name.endswith((".xml", ".rels")):
                    self.assertNotIn(b"file://", deck.read(name))


if __name__ == "__main__":
    unittest.main()
