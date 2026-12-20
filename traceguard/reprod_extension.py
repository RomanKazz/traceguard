"""Independent, fixed follow-up to the six-record REPROD pilot. Numeric replay has no dependencies."""

import argparse
from collections import Counter
import csv
import gzip
import hashlib
import io
from itertools import combinations, zip_longest
import json
from pathlib import Path
import tempfile

from . import reprod as pilot
from .collection_v2 import digest
from .context import export_fit
from .context.evidence import encode, evaluate
from .context.features import DATA, ROOT
from .context.learn import rule_volume
from .native_suite import load
from .reprod_input import PART_BYTES, archive_digest, fetch_archive, ranges, read_recording
from .study.models import require

PLAN = DATA / "reprod_extension.json"
CAPTURE = DATA / "reprod_capture.json"
MARKERS = DATA / "reprod_sentinels.csv"
MARKER_PLAN = DATA / "reprod_sentinels.json"
MANIFEST = DATA / "reprod_extension_logs.json"
VECTORS = DATA / "reprod_extension_vectors.jsonl.gz"
RESULTS = DATA / "reprod_extension_results.json"
TABLE = DATA / "reprod_extension.csv"
EXTRA_PLAN = DATA / "reprod_transfer.json"
EXTRA_RESULTS = DATA / "reprod_transfer_results.json"
LOCAL = ROOT / "recordings/reprod-extension"
METHODS = ("previous", "forest", "volume")
FROZEN = {
    "reprod.json",
    "reprod_catalog.csv",
    "context_freeze.json",
    "context_forest.json",
    "early_forest.json",
}


def cohort(plan, pilot_plan, original_manifest):
    """Recreate all 89 eligible unused indices. Neither model outcomes nor marker flags enter selection."""
    frozen = plan["frozen_sha256"]
    require(
        set(frozen) == FROZEN and all(digest(DATA / f) == frozen[f] for f in FROZEN),
        "The original protocol, catalog, thresholds or models changed",
    )
    eligible = pilot.check_selection(pilot_plan, original_manifest)
    rows = [r for r in eligible if r["member"] not in pilot_plan["members"]]

    def key(row):
        return hashlib.sha256((plan["seed"] + str(row["member"])).encode("ascii")).digest()

    rows.sort(key=key)
    require(
        len(rows) == 89
        and [r["member"] for r in rows] == plan["members"]
        and plan["limits"]
        == [{"members": n, "archive_bytes": sum(r["bytes"] for r in rows[:n])} for n in (8, 23, 89)],
        "Unexpected confirmation cohort or order",
    )
    return rows


def density_flags():
    """The provider's density annotation is descriptive. It is not a class label or an input."""
    doc = load(MARKER_PLAN)
    require(
        digest(PLAN) == doc["parent_sha256"]
        and digest(MARKERS) == doc["flags_sha256"]
        and load(pilot.MANIFEST)["summary_sha256"] == doc["metadata_sha256"],
        "Unexpected external annotations",
    )
    with MARKERS.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    flags = {int(row["member"]): row["density_change"] for row in rows}
    require(
        len(rows) == len(flags) == 405
        and set(flags) == set(range(1, 406))
        and Counter(flags.values()) == {"1": 279, "0": 117, "": 9},
        "Incomplete density flags",
    )
    return flags


def validate_manifest(rows, manifest):
    entries = manifest["logs"]
    require(len(entries) == len(rows), "Incomplete confirmation manifest")
    checksums = set()
    for entry, row in zip(entries, rows):
        require(
            set(entry) == {"member", "volume", "offset", "bytes", "pml_bytes", "sha256"}
            and all(type(entry[k]) is int and entry[k] == row[k] for k in ("member", "volume", "bytes"))
            and type(entry["pml_bytes"]) is int
            and 0 < entry["pml_bytes"] < 6 * 2**30
            and len(entry["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in entry["sha256"])
            and entry["sha256"] not in checksums,
            "Unverified or duplicated log entry",
        )
        checksums.add(entry["sha256"])
        list(ranges(entry["volume"], entry["offset"], entry["bytes"]))
    pilots = load(pilot.MANIFEST)["logs"]
    pilot_sums = {entry["sha256"] for entry in pilots}
    require(not checksums.intersection(pilot_sums), "A pilot recording leaked into the confirmation logs")
    stop = 0
    for entry in sorted(entries + pilots, key=lambda x: (x["volume"], x["offset"])):
        start = entry["volume"] * PART_BYTES + entry["offset"]
        require(start >= stop, "Overlapping archive ranges")
        stop = start + entry["bytes"]


def inputs():
    plan, first, manifest = load(PLAN), load(pilot.PLAN), load(MANIFEST)
    selected = cohort(plan, first, load(pilot.MANIFEST))
    closed = load(CAPTURE)
    n = closed["completed"]
    levels = [r["members"] for r in plan["limits"]]
    require(
        digest(PLAN) == closed["parent_sha256"]
        and closed["counts"] == levels
        and len(selected) == closed["selected"] == 89
        and len(manifest["logs"]) == n == 31
        and closed["unavailable"] == plan["members"][n:]
        and closed["interrupted"] == plan["members"][n : n + 4]
        and closed["threshold"] == max(k for k in levels if k <= n)
        and sum(r["bytes"] for r in selected[:n]) == closed["archive_bytes"]
        and sum(r["pml_bytes"] for r in manifest["logs"]) == closed["pml_bytes"],
        "Changed stopping point or coverage",
    )
    rows = selected[:n]
    validate_manifest(rows, manifest)
    return rows, dict(first, members=plan["members"][:n]), manifest


def status(record):
    if not record["instances"]:
        return "unattributed"
    if record["alerts"]["forest"] is None:
        return "incomplete"
    return "scored" if any(p["windows"] for p in record["instances"]) else "no_gate"


def summarize(records, methods=METHODS):
    """One vote per log. No-gate logs count as negative decisions. Unknowns enter only the bounds."""
    valid = [r for r in records if r["status"] in ("scored", "no_gate")]
    unresolved = len(records) - len(valid)
    counts = Counter(r["status"] for r in records)
    alerts = {k: sum(r["alerts"][k] for r in valid) for k in methods}
    return dict(
        logs=len(records),
        evaluable=len(valid),
        scored=counts["scored"],
        no_gate=counts["no_gate"],
        unattributed=counts["unattributed"],
        incomplete=counts["incomplete"],
        unknown=unresolved,
        alerts=alerts,
        negatives={k: len(valid) - v for k, v in alerts.items()},
        possible_alerts={k: [v, v + unresolved] for k, v in alerts.items()},
    )


def paired(records, comparisons=None):
    valid = [r["alerts"] for r in records if r["status"] in ("scored", "no_gate")]
    pairs = {}
    for a, b in comparisons if comparisons is not None else combinations(METHODS, 2):
        tab = Counter((r[a], r[b]) for r in valid)
        pairs[a + "_vs_" + b] = dict(
            both=tab[True, True],
            first_only=tab[True, False],
            second_only=tab[False, True],
            neither=tab[False, False],
        )
    return pairs


def transfer(lines, primary, model, cutoff):
    """Evaluate the two additional frozen methods only after completing the original comparison."""
    records = []
    for line, anchor in zip_longest(lines, primary["records"]):
        require(
            anchor is not None
            and line is not None
            and line["member"] == anchor["member"]
            and len(line["instances"]) == len(anchor["instances"]),
            "Unmatched follow-up log",
        )
        sequence = bytearray()
        for instance, expected in zip(line["instances"], anchor["instances"]):
            require(len(instance["windows"]) == expected["windows"], "Different follow-up inputs")
            for _, _, v in instance["windows"]:
                forest = evaluate(model["trees"], v) >= model["threshold"]
                rule = rule_volume(v) >= cutoff
                sequence.append(int(forest) + 2 * int(rule))
        valid = anchor["status"] in ("scored", "no_gate")
        alerts = dict(
            forest=anchor["alerts"]["forest"],
            volume=anchor["alerts"]["volume"],
            candidate=any(x & 1 for x in sequence) if valid else None,
            volume_refit=any(x & 2 for x in sequence) if valid else None,
        )
        records.append(
            dict(
                member=anchor["member"],
                status=anchor["status"],
                alerts=alerts,
                decision_sha256=hashlib.sha256(sequence).hexdigest(),
            )
        )
    methods = ("forest", "candidate", "volume", "volume_refit")
    summary = summarize(records, methods)
    require(
        all(summary[k] == primary["overall"][k] for k in ("logs", "evaluable", "scored", "unknown"))
        and all(summary["alerts"][k] == primary["alerts"][k] for k in ("forest", "volume")),
        "Different follow-up coverage",
    )
    return dict(overall=summary, paired=paired(records, [methods[:2], methods[2:]]), records=records)


def extra_check(primary, publish=False):
    plan = load(EXTRA_PLAN)
    locked = (PLAN, export_fit.PLAN, export_fit.MODEL, export_fit.FREEZE, export_fit.RESULTS)
    require(
        plan["parent"] == load(PLAN)["id"]
        and plan["locked_sha256"] == {p.name: digest(p) for p in locked}
        and digest(VECTORS) == primary["checksums"][VECTORS.name],
        "Unexpected follow-up plan, data or models",
    )
    model, frozen = export_fit.frozen()
    with gzip.open(VECTORS, "rt", encoding="utf-8") as lines:
        extra = transfer((json.loads(line) for line in lines), primary, model, frozen["thresholds"]["volume"])
    extra["coverage"] = coverage(extra["records"], tuple(extra["overall"]["alerts"]))
    extra["checksums"] = {p.name: digest(p) for p in (EXTRA_PLAN, RESULTS, VECTORS)}
    if publish:
        EXTRA_RESULTS.write_bytes((json.dumps(extra, indent=2, allow_nan=False) + "\n").encode())
    else:
        require(load(EXTRA_RESULTS) == extra, "Changed follow-up comparison")
    print("Дополнительная проверка на тех же журналах.", extra["overall"]["alerts"])
    return extra


def assemble(evidence, plan, manifest, rows, flags):
    result = pilot.analyze(evidence, plan, manifest)
    records = result["records"]
    for row, record in zip(rows, records):
        key = record["member"]
        require(key == row["member"] and flags[key] in ("0", "1"), "Unmatched log annotation")
        record.update(status=status(record), density_change=int(flags[key]), new_files=row["new_files"])
    groups = {
        "one_file": [r for r in records if r["new_files"] == 1],
        "multiple_files": [r for r in records if r["new_files"] > 1],
        "density_changed": [r for r in records if r["density_change"] == 1],
        "density_unchanged": [r for r in records if r["density_change"] == 0],
    }
    result.update(
        readable_logs=len(records),
        overall=summarize(records),
        paired=paired(records),
        groups={name: summarize(group) for name, group in groups.items()},
    )
    require(
        result["overall"]["alerts"] == result["alerts"]
        and result["overall"]["evaluable"] == result["complete_logs"],
        "Inconsistent coverage",
    )
    return result


def coverage(records, methods=METHODS):
    closed = load(CAPTURE)
    n = closed["threshold"]
    require(len(records) == closed["completed"] and n < len(records), "Incomplete coverage")
    pending = [dict(status="unavailable") for _ in closed["unavailable"]]
    return dict(
        checkpoint=summarize(records[:n], methods),
        additional=summarize(records[n:], methods),
        selected=summarize(records + pending, methods),
        unavailable=len(pending),
    )


def table(records, pending=()):
    buf = io.StringIO()
    out = csv.writer(buf, lineterminator="\n")
    out.writerow(
        ["member", "density_change", "new_files", "instances", "renames", "windows", "status", *METHODS]
    )
    for r in records:
        ps = r["instances"]
        valid = r["alerts"]["forest"] is not None
        out.writerow(
            [
                r["member"],
                r["density_change"],
                r["new_files"],
                len(ps),
                sum(p["operations"][3] for p in ps) if valid else "",
                sum(p["windows"] for p in ps) if valid else "",
                r["status"],
                *(int(r["alerts"][k]) if valid else "" for k in METHODS),
            ]
        )
    for r in pending:
        out.writerow(
            [r["member"], r["density_change"], r["new_files"], "", "", "", "unavailable", "", "", ""]
        )
    return buf.getvalue().encode("ascii")


def check(publish=False):
    rows, plan, manifest = inputs()
    with gzip.open(VECTORS, "rt", encoding="utf-8") as lines:
        result = assemble((json.loads(line) for line in lines), plan, manifest, rows, density_flags())
    result["checksums"] = {
        p.name: digest(p) for p in (PLAN, CAPTURE, MANIFEST, MARKER_PLAN, MARKERS, VECTORS)
    }
    result["coverage"] = coverage(result["records"])
    flags = density_flags()
    full = cohort(load(PLAN), load(pilot.PLAN), load(pilot.MANIFEST))
    pending = [dict(r, density_change=flags[r["member"]]) for r in full[len(rows) :]]
    csv_bytes = table(result["records"], pending)
    if publish:
        RESULTS.write_bytes((json.dumps(result, indent=2, allow_nan=False) + "\n").encode())
        TABLE.write_bytes(csv_bytes)
    else:
        require(load(RESULTS) == result and TABLE.read_bytes() == csv_bytes, "Confirmation results differ")
    s = result["overall"]
    print(
        f"REPROD. Доступно {s['logs']} из {result['coverage']['selected']['logs']} журналов. Полных проверок {s['evaluable']}, "
        f"без окон {s['no_gate']}, неизвестный результат {s['unknown']}. "
        f"Сигналов по журналам {s['alerts']}."
    )
    return result


def from_recording(entry, folder, *, memory):
    path = folder / f"trace-{entry['member']}.zip"
    require(
        path.stat().st_size == entry["bytes"] and archive_digest(path) == entry["sha256"],
        "Unexpected PML archive",
    )
    rows = read_recording(path, expected_size=entry["pml_bytes"], memory=memory)
    return encode(dict(member=entry["member"], sha256=entry["sha256"], instances=rows)).encode("utf-8")


def verify_source(*, member=None, download=False, memory=False):
    """Use an existing local recording, or explicitly fetch one verified ZIP at a time."""
    _, plan, manifest = inputs()
    require(member is None or member in plan["members"], "Member outside the confirmation cohort")
    if download:
        LOCAL.mkdir(parents=True, exist_ok=True)
    tested = 0
    with gzip.open(VECTORS, "rb") as lines:
        for entry in manifest["logs"]:
            expected = lines.readline()
            require(expected, "Missing input data")
            if member is not None and entry["member"] != member:
                continue
            print("Сверяю журнал", entry["member"], flush=True)
            local_copy = LOCAL / f"trace-{entry['member']}.zip"
            if download and not local_copy.exists():
                with tempfile.TemporaryDirectory(dir=LOCAL) as tmp:
                    fetch_archive(entry, Path(tmp))
                    actual = from_recording(entry, Path(tmp), memory=memory)
            else:
                actual = from_recording(entry, LOCAL, memory=memory)
            require(actual == expected, "The original log yielded different inputs")
            tested += 1
        require(not lines.read(1), "Extra confirmation data")
    print("С исходными журналами совпало записей", tested)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="сверить числовые данные без сети")
    source = sub.add_parser("source", help="сверить исходные журналы Process Monitor")
    source.add_argument("--member", type=int, help="повторить один журнал по номеру")
    source.add_argument(
        "--download",
        action="store_true",
        help="запросить недостающие из 31 проверенной записи с Zenodo, около 10,6 ГБ",
    )
    source.add_argument("--memory", action="store_true", help="временная распаковка в оперативной памяти")
    args = parser.parse_args()
    if args.command == "check":
        extra_check(check())
    else:
        verify_source(member=args.member, download=args.download, memory=args.memory)


if __name__ == "__main__":
    main()
