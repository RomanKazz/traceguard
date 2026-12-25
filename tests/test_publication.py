"""Consistency checks for the public copy, without requiring the private lab."""

from io import BytesIO
import json
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urljoin
from xml.etree import ElementTree as ET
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

    def test_windows_trials_and_file_counts(self):
        data = load(public.RESULT)
        self.assertEqual(set(data["summary"]["methods"]), {"early", "local_raw", "suffix2", "suffix4"})
        self.assertEqual({k: v["total"] for k, v in data["summary"]["paced"].items()}, {"O": 0, "E": 360})
        self.assertCountEqual([s["order"] for s in data["sessions"]], ["OE", "EO"] * 6)
        for session in data["sessions"]:
            self.assertEqual(set(session["modes"]), {"O", "E"})
        self.assertEqual(
            page.session_table().splitlines()[0].split(",")[2:4], ["saved_observe", "saved_windows"]
        )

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
        documents = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")]
        documents.extend(ROOT / folder / "README.md" for folder in ("examples", "recordings", "report"))
        for doc in documents:
            for href in re.findall(r"\]\(([^ )]+)", doc.read_text(encoding="utf-8")):
                if href.startswith(("http://", "https://", "#")):
                    continue
                path = (doc.parent / unquote(href.split("#", 1)[0])).resolve()
                self.assertTrue(path.is_file() or path.is_dir(), f"{doc.relative_to(ROOT)}: {href}")
                self.assertNotIn(path.relative_to(ROOT).parts[0], {"recordings", "output", ".tools", "tmp"})

    def test_slides_match_the_external_and_held_out_results(self):
        with ZipFile(ROOT / "presentation/TraceGuard.pptx") as deck:

            def data_rows(index):
                slide = ET.fromstring(deck.read(f"ppt/slides/slide{index}.xml"))
                rows = slide.findall(".//{*}tbl/{*}tr")
                return [["".join(cell.itertext()) for cell in row.findall("{*}tc")[1:]] for row in rows[1:]]

            logs = load(ROOT / "experiments/writes_results.json")["reprod"]
            results = []
            for series in ("extension", "holdout", "validation"):
                data = logs[series]
                results.append(
                    [f"{data['counts'][key]} из {data['known']}" for key in ("prior", "forest", "union")]
                )
            self.assertEqual(data_rows(8), results)
            data = load(ROOT / "experiments/activity_holdout_results.json")
            expected = []
            for method in ("original", "expanded", "peak"):
                metrics = data["overall"][method]
                expected.append(
                    [
                        f"{metrics['tp']} из {metrics['tp'] + metrics['fn']}",
                        f"{metrics['fp']} из {metrics['fp'] + metrics['tn']}",
                        f"{metrics['balanced_accuracy'] * 100:.2f} %".replace(".", ","),
                    ]
                )
            self.assertEqual(data_rows(9), expected)

    def test_file_retention_chart_and_workbook(self):
        burst = load(ROOT / "experiments/burst_results.json")["results"]
        expected = [
            (label, burst[arm]["saved"])
            for label, arm in (("Журнал", "initial"), ("Сигнал", "signal"), ("Повтор", "repeat"))
        ]
        with ZipFile(ROOT / "presentation/TraceGuard.pptx") as deck:
            chart = ET.fromstring(deck.read("ppt/slides/charts/chart1.xml"))
            labels = chart.findall(".//{*}ser/{*}cat//{*}pt/{*}v")
            counts = chart.findall(".//{*}ser/{*}val//{*}pt/{*}v")
            self.assertEqual([p.text for p in labels], [label for label, _ in expected])
            self.assertEqual([int(p.text) for p in counts], [count for _, count in expected])
            (workbook,) = [name for name in deck.namelist() if name.endswith(".xlsx")]
            with ZipFile(BytesIO(deck.read(workbook))) as data:
                sheet = ET.fromstring(data.read("xl/worksheets/sheet1.xml"))
                rows = sheet.findall(".//{*}row")[1:]
                self.assertEqual(
                    [("".join(row[0].itertext()), int(row[1].findtext("{*}v"))) for row in rows], expected
                )

    def test_defence_artifacts(self):
        for path in ("report/brief-report.pdf", "presentation/TraceGuard.pdf"):
            self.assertTrue((ROOT / path).read_bytes().startswith(b"%PDF-"), path)
        with ZipFile(ROOT / "presentation/TraceGuard.pptx") as deck:
            self.assertIsNone(deck.testzip())
            slides = {s for s in deck.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", s)}
            order = ET.fromstring(deck.read("ppt/presentation.xml")).find("{*}sldIdLst")
            rels = ET.fromstring(deck.read("ppt/_rels/presentation.xml.rels"))
            targets = {r.attrib["Id"]: r.attrib["Target"] for r in rels}
            rel_id = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
            ordered = [
                urljoin("/ppt/presentation.xml", targets[s.attrib[rel_id]]).lstrip("/") for s in order
            ]
            self.assertCountEqual(ordered, slides)
            self.assertEqual(len(ordered), 11)
            tasks = ET.fromstring(deck.read(ordered[2]))
            results = ET.fromstring(deck.read(ordered[-1]))
            self.assertIn("Цель и задачи", tasks.itertext())
            self.assertIn("Результаты, выносимые на защиту", results.itertext())
            self.assertEqual(len(tasks.findall(".//{*}buChar")), 4)
            self.assertEqual(len(results.findall(".//{*}buChar")), 4)
            self.assertTrue(
                any(f.startswith("ppt/embeddings/") and f.endswith(".xlsx") for f in deck.namelist())
            )
            for name in deck.namelist():
                self.assertFalse(name.startswith(("ppt/notes", "ppt/comments")), name)
                if name.endswith((".xml", ".rels")):
                    self.assertNotIn(b"file://", deck.read(name))


if __name__ == "__main__":
    unittest.main()
