"""Collect isolated ETW sessions in the local Windows 11 guest. Never used by public replay."""

import json
from pathlib import Path
import subprocess
import sys
import uuid

from .features import ROOT, PLAN, PLAN_DATA, FREEZE, MODEL, DEV, TEST, replay
from ..collection_v2 import digest
from ..live_ai import atomic_json
from ..native_suite import load
from ..study.models import require

OUTPUT = ROOT / "recordings/context-v1"
LOG = OUTPUT / "attempts.json"
FILES = [
    "cases.json",
    "collector-summary.json",
    "context-events.jsonl",
    "early-decisions.jsonl",
    "early-publication.json",
    "collector-resources.json",
]


def read_log():
    ledger = load(LOG) if LOG.exists() else {"plan": digest(PLAN), "attempts": []}
    require(ledger["plan"] == digest(PLAN), "The study plan changed after capture began")
    return ledger


def checksums(folder):
    return [digest(folder / name) for name in FILES]


def same_build(first, current):
    """The SDK embeds HEAD. Only the recorded, IL-checked revision pair is interchangeable."""
    keys = ("collector", "fixture", "powershell")
    if all(first[k] == current[k] for k in keys):
        return True
    if (first["phase"], current["phase"]) != ("train", "test"):
        return False
    proof = load(PLAN.with_name("context_builds.json"))
    return first["powershell"] == current["powershell"] == proof["powershell"] and all(
        proof[batch["phase"]][k] == batch[k] for batch in (first, current) for k in ("collector", "fixture")
    )


def check_trial(folder, phase, slot, previous=None):
    info, batch = load(folder / "collector-summary.json"), load(folder / "cases.json")
    expected = None if phase == "train" else digest(MODEL)
    require(
        batch["phase"] == phase
        and batch["slot"] == slot
        and batch["plan"] == digest(PLAN)
        and info["local_forest"] == PLAN_DATA["original_model_sha256"]
        and info["context_forest"] == expected,
        "Wrong plan, model, phase or slot",
    )
    require(
        info["events_lost"] == info["exported_events"] == 0
        and not info["failure"]
        and not info["session_still_active"]
        and info["flush_ms"] == 25,
        "Invalid ETW session",
    )
    if previous:
        require(
            same_build(previous, batch),
            "Different fixture or collector within the study",
        )
    pairs = PLAN_DATA[phase]
    tasks = {j: (i, y) for i, pair in enumerate(pairs) for y, j in enumerate(pair)}
    cases = batch["cases"]
    require(len(cases) == len(tasks) and {c["job"] for c in cases} == set(tasks), "Incomplete task set")
    events = [json.loads(line) for line in (folder / "context-events.jsonl").read_text().splitlines()]
    decisions = [json.loads(line) for line in (folder / "early-decisions.jsonl").read_text().splitlines()]
    times = load(folder / "early-publication.json")
    require(len(times) == len(decisions) == info["local_scores"], "Missing publication evidence")
    used = set()
    for c in cases:
        i, label = tasks[c["job"]]
        n = PLAN_DATA["counts"][(slot + i) % len(PLAN_DATA["counts"])]
        gap = PLAN_DATA["pace_ms"][(slot - 1 + 3 * i) % len(PLAN_DATA["pace_ms"])]
        require(
            (c["count"], c["delay"], c["preserved"], c["seed"])
            == (n, gap, 0 if label else n, PLAN_DATA["seed"] + 100 * slot + i + 10000 * (phase == "test")),
            "Failed output verification or wrong fixture parameters",
        )
        streams = [
            e
            for e in events
            if e["pid"] == c["pid"]
            and e["start"] <= c["begin"]
            and e["events"]
            and e["events"][0][0] <= c["begin"] <= e["events"][-1][0]
        ]
        require(len(streams) == 1, "Ambiguous ETW attribution")
        stream = streams[0]
        rows = [r for r in decisions if r["pid"] == stream["pid"] and r["start"] == stream["start"]]
        match = list(replay(stream["events"], c["frequency"]))
        require(len(rows) == len(match), "Missing model evaluation")
        for (index, x, v), r in zip(match, rows):
            require(
                not r["verified"]
                and r["index"] == index
                and r["completed"] == stream["events"][index][0]
                and x == r["features"]
                and all(abs(a - b) < 1e-12 for a, b in zip(v, r["vector"]))
                and len(r["vector"]) == len(v),
                "Python/Windows feature mismatch",
            )
            used.add(r["id"])
    require(used == set(range(1, len(times) + 1)), "Unattributed prediction")
    # Full validation, including a score replay, also runs on the published records.
    from .evidence import sanitize, verify_session

    session = sanitize(folder)
    verify_session(session, phase, slot)
    return session


def run_guest(phase, slot, token):
    """Run only the predefined, bounded workloads in the local test guest."""
    require(
        phase in ("train", "test", "benign", "exports", "moveTrain", "moveTest", "moveStress", "moveMatched")
        and type(slot) is int
        and 1 <= slot <= 12
        and uuid.UUID(token).hex == token,
        "Unexpected guest job",
    )
    relative = ROOT.relative_to(Path.home())
    require("'" not in str(relative), "Unexpected character in shared path")
    unc = "\\\\Mac\\Home\\" + str(relative).replace("/", "\\")
    command = rf"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$env:DOTNET_ROOT='C:\TraceGuardLab\dotnet'
$env:PATH="$env:DOTNET_ROOT;$env:PATH"
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
& '{unc}\scripts\windows\Demo-Context.ps1' -RunId {token} -Phase {phase} -Slot {slot} -ExportStudy
"""
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/windows/Run-ProjectCommand.py"), command],
        check=True,
        timeout=140,
    )


def collect(phase, single=False):
    require(phase in ("train", "test"), "Unsupported phase")
    OUTPUT.mkdir(exist_ok=True)
    state = read_log()
    if phase == "test":
        frozen = load(FREEZE)
        require(
            frozen["model_sha256"] == digest(MODEL)
            and frozen["train_sha256"] == digest(DEV)
            and frozen["plan_sha256"] == digest(PLAN),
            "Freeze training before any test collection",
        )
    else:
        require(not any(a["phase"] == "test" for a in state["attempts"]), "Training closed")
    done = [a for a in state["attempts"] if a["status"] == "ok"]
    first = load(OUTPUT / done[0]["id"] / "cases.json") if done else None
    for a in done:
        require(a["digests"] == checksums(OUTPUT / a["id"]), "Local evidence changed")
    start = 1 + sum(a["phase"] == phase for a in done)
    require(
        start > PLAN_DATA[phase + "_sessions"] or not (DEV if phase == "train" else TEST).exists(),
        "Published series already exists. Run Demo-Context.ps1 for a new independent demonstration",
    )
    for slot in range(start, PLAN_DATA[phase + "_sessions"] + 1):
        token = uuid.uuid4().hex
        attempt = dict(id=token, phase=phase, slot=slot, status="interrupted")
        state["attempts"].append(attempt)
        atomic_json(LOG, state)
        print(f"Starting {phase} slot {slot}", flush=True)
        folder = OUTPUT / token
        try:
            run_guest(phase, slot, token)
            session = check_trial(folder, phase, slot, first)
            if first is None:
                first = load(folder / "cases.json")
            attempt.update(status="ok", digests=checksums(folder))
            print("Accepted", slot, len(session["cases"]), "complete processes", flush=True)
        except Exception as exc:
            attempt.update(status="technical", reason=str(exc)[:300])
            raise
        finally:
            atomic_json(LOG, state)
        if single:
            return
