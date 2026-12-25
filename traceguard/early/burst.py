"""Recount independently hashed files and replay decisions for unpaced, supervised fixtures."""

import gzip
import hashlib
import json
from pathlib import PureWindowsPath
import re
from statistics import median

from .public import FOLDER, PLAN as EARLY, model, score
from .portable import DATA
from ..collection_v2 import digest
from ..context.evidence import encode
from ..native_suite import load
from ..study.models import require

PLAN = FOLDER / "burst.json"
PROOFS = FOLDER / "burst.jsonl.gz"
RESULTS = FOLDER / "burst_results.json"
LOCAL = DATA / "burst-v1"
ORIGINAL = hashlib.sha256(b"A" * 1048576).hexdigest()
CHANGED = hashlib.sha256(b"B" * 1048576).hexdigest()


def release(plan, arm):
    """Match the supervisor's process handle to decisions and publish only relative times."""
    root = LOCAL / arm
    summary = load(root / "collector-summary.json")
    rows = [json.loads(line) for line in (root / "early-decisions.jsonl").read_bytes().splitlines()]
    clocks = load(root / "early-publication.json")
    require(
        len(rows) == len(clocks) == summary["local_scores"]
        and summary["local_forest"] == plan["sha256"]
        and not summary["failure"]
        and not summary["session_still_active"]
        and not summary["events_lost"]
        and summary["flush_ms"] == 25,
        "Invalid ETW session",
    )
    seen = set()
    samples = []
    last = summary["ready_qpc"]
    for i, order in enumerate(plan["order"], 1):
        for mode in order:
            r = load(root / f"{i:02}-{mode}.json")
            folder = PureWindowsPath(r["root"])
            launch = r["launched"]
            require(
                r["mode"] == mode
                and last <= launch < r["exited"] <= summary["end_qpc"]
                and r["frequency"] == summary["qpc_frequency"]
                and (r["exit_code"] == 0 or r["requested"] is not None),
                "Incomplete fixture",
            )
            last = r["exited"]
            decisions = []
            first = None
            for pos, (row, clock) in enumerate(zip(rows, clocks), 1):
                if row["pid"] != r["pid"] or not launch <= row["start"] <= r["exited"]:
                    continue
                require(
                    pos == row["id"]
                    and pos not in seen
                    and not row["verified"]
                    and PureWindowsPath(row["image"]).name == "traceguard.simulation.exe"
                    and PureWindowsPath(row["path"]).parent == PureWindowsPath(row["target"]).parent == folder
                    and row["target"] == row["path"] + ".simulated",
                    "Unrelated fixture decision",
                )
                seen.add(pos)
                if first is None and row["alert"]:
                    first = f"E{pos}"
                decisions.append(
                    [row["features"], row["score"], row["alert"], row["decided"] - launch, clock - launch]
                )
            requested = r["requested"]
            require(
                (requested is None and r["decision"] is None)
                or (mode == "E" and first and r["decision"] == first),
                "Wrong decision used for intervention",
            )
            require([h["index"] for h in r["hashes"]] == list(range(plan["files"])), "Missing proof")
            samples.append(
                dict(
                    pair=i,
                    mode=mode,
                    exited=r["exited"] - launch,
                    requested=None if requested is None else requested - launch,
                    decisions=decisions,
                    files=[[h["original"], h["sha256"]] for h in r["hashes"]],
                )
            )
    require(len(seen) == len(rows), "Unattributed decision")
    return dict(
        arm=arm,
        frequency=summary["qpc_frequency"],
        lost=summary["events_lost"],
        watcher_errors=summary["watcher_errors"],
        samples=samples,
    )


def count_files(files):
    saved = partial = 0
    require(len(files) == 32, "Unexpected number of files")
    for original, sha in files:
        require(
            type(original) is bool and isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha),
            "Malformed file evidence",
        )
        if original and sha == ORIGINAL:
            saved += 1
        elif original or sha != CHANGED:
            partial += 1
    return saved, partial


def summarize(arm, plan, trees):
    hz = arm["frequency"]
    require(
        type(hz) is int and hz > 0 and not arm["lost"] and len(arm["samples"]) == 2 * plan["pairs"],
        "Invalid session",
    )
    delays = []
    counts = []
    partial = controls = 0
    for j, r in enumerate(arm["samples"]):
        mode = plan["order"][j // 2][j % 2]
        require((r["pair"], r["mode"]) == (1 + j // 2, mode), "Unbalanced pairs")
        first = None
        last = 0
        for vector, prob, alert, decided, published in r["decisions"]:
            require(
                abs(score(trees, vector) - prob) < 1e-12
                and alert is (prob >= 0.5)
                and last <= decided <= published,
                "Different Windows decision",
            )
            last = published
            if alert and first is None:
                first = decided, published
        saved, damaged = count_files(r["files"])
        stop = r["requested"]
        if stop is not None:
            require(mode == "E" and first and first[1] <= stop <= r["exited"], "Missing or late stop request")
            delays.append((stop - first[1]) * 1000 / hz)
        else:
            require(saved == damaged == 0, "Unfinished control or unverified stop")
        if mode == "E":
            counts.append(saved)
            partial += damaged
        else:
            controls += saved
    return dict(
        observed_saved=controls,
        saved=sum(counts),
        files=32 * len(counts),
        partial=partial,
        requested=len(delays),
        saved_per_run=counts,
        median_publication_to_request_ms=round(median(delays), 4) if delays else None,
        events_lost=arm["lost"],
        watcher_errors=arm["watcher_errors"],
    )


def check(write=False, local=False):
    plan = load(PLAN)
    early = load(EARLY)
    require(
        plan["sha256"] == early["forest_sha256"]
        and plan["order"] == ["OE", "EO"] * 6
        and (plan["files"], plan["bytes"], plan["pairs"], plan["delay_ms"]) == (32, 1048576, 12, 0),
        "Different burst plan",
    )
    trees = model(early)
    if write or local:
        source = b"".join(encode(release(plan, arm)).encode() for arm in plan["runs"])
        if write:
            PROOFS.write_bytes(gzip.compress(source, mtime=0))
        require(gzip.decompress(PROOFS.read_bytes()) == source, "Local burst evidence differs")
    with gzip.open(PROOFS, "rb") as f:
        arms = list(map(json.loads, f))
    require([a["arm"] for a in arms] == list(plan["runs"]), "Missing burst session")
    result = dict(
        plan=digest(PLAN), proofs=digest(PROOFS), results={a["arm"]: summarize(a, plan, trees) for a in arms}
    )
    if write:
        RESULTS.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(load(RESULTS) == result, "Burst results changed")
    print("Остановка без пауз. Сохранено из 384", {k: r["saved"] for k, r in result["results"].items()})
    return result
