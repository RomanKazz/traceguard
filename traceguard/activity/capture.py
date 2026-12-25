"""Only the local Windows lab needs Parallels. Share anonymous numbers, never guest identities."""

import json
import uuid
from .window import (
    LOCAL,
    PLAN,
    SPEC,
    MODEL,
    FREEZE,
    FOLLOW,
    MATCH_PLAN,
    MIXED,
    PATHS,
    replay,
    HOLDOUT,
    EXPANDED,
)
from ..collection_v2 import digest
from ..context.capture import FILES, run_guest
from ..context.features import MODEL as ORIGINAL
from ..context.evidence import encode
from ..live_ai import atomic_json
from ..native_suite import load
from ..study.models import require

LEDGER = LOCAL / "attempts.json"
PLANS = dict(stress=FOLLOW, matched=MATCH_PLAN, holdout=HOLDOUT)
BUILDS = dict(stress="stress_build", matched="matched_build", holdout="holdout_build")
PROOF = FILES + ["activity-events.jsonl", "activity-decisions.jsonl", "activity-publication.json"]


def checks(folder):
    return [digest(folder / name) for name in PROOF]


def trial(folder, phase, slot):
    def lines(name):
        return [json.loads(row) for row in (folder / name).read_bytes().splitlines()]

    receipt = load(folder / "cases.json")
    info = load(folder / "collector-summary.json")
    expected = None if phase == "train" else digest(MODEL)
    frequency = info["qpc_frequency"]
    require(
        receipt["phase"] == "move" + phase.title()
        and receipt["plan"] == digest(PLANS.get(phase, PLAN))
        and info.get("activity_comparison") == (digest(FREEZE) if phase == "stress" else None)
        and info.get("activity_mixed")
        == (digest(EXPANDED) if phase == "holdout" else digest(MIXED) if phase == "matched" else None)
        and receipt["slot"] == slot
        and info["local_forest"] == load(PLAN.with_name("context.json"))["original_model_sha256"]
        and info["context_forest"] == digest(ORIGINAL)
        and info["activity_enabled"] is True
        and info["activity_forest"] == expected
        and info["events_lost"] == info["exported_events"] == 0
        and not info["failure"]
        and not info["session_still_active"]
        and info["flush_ms"] == 25,
        "Incomplete activity capture or changed model",
    )
    streams = lines("activity-events.jsonl")
    files = lines("context-events.jsonl")
    decisions = lines("activity-decisions.jsonl")
    times = load(folder / "activity-publication.json")
    require(
        info["activity_scores"] == len(decisions) == len(times)
        and info["local_scores"]
        == len(lines("early-decisions.jsonl"))
        == len(load(folder / "early-publication.json")),
        "Missing decision receipts",
    )
    cases = {}
    used = set()
    for c in receipt["cases"]:
        hits = [
            s
            for s in streams
            if s["pid"] == c["pid"]
            and s["start"] <= c["begin"]
            and s["events"]
            and c["begin"] <= s["events"][0][0] <= c["last"]
        ]
        require(len(hits) == 1 and c["job"] not in cases, "Ambiguous or missing process instance")
        stream = hits[0]
        events = stream["events"]

        def same(r):
            return (r["pid"], r["start"]) == (stream["pid"], stream["start"])

        require(
            [s["events"] for s in files if same(s)] == [[e for e in events if e[1] < 5]],
            "Non-file events changed file evidence",
        )
        require(
            info["ready_qpc"]
            <= stream["start"]
            <= c["begin"]
            <= events[0][0]
            <= c["first"]
            <= c["last"]
            <= info["end_qpc"]
            and events[-1][0] <= info["end_qpc"],
            "Unexpected clock order",
        )
        start = c["first"]
        relative = [[e[0] - events[0][0], *e[1:]] for e in events]
        rows = [(i, r) for i, r in enumerate(decisions) if same(r)]
        windows = list(replay(relative, frequency))
        require(len(rows) == len(windows), "Mismatched Windows window count")
        scores = []
        for (i, r), (index, v) in zip(rows, windows):
            require(
                i not in used
                and r["index"] == index
                and len(r["vector"]) == len(v)
                and all(abs(x - y) < 1e-12 for x, y in zip(r["vector"], v))
                and start <= events[index][0] <= r["received"] <= r["decided"] <= times[i] <= info["end_qpc"],
                "Activity snapshot or delivery mismatch",
            )
            used.add(i)
            evidence = [index, r["score"], r["alert"], times[i] - start]
            if phase == "stress":
                evidence.extend([r["treeScore"], r["treeAlert"]])
            if phase in ("matched", "holdout"):
                evidence.extend([r["mixedScore"], r["mixedAlert"]])
            scores.append(evidence)
        cases[c["job"]] = dict(
            events=relative,
            first=start - events[0][0],
            last=c["last"] - start,
            proof={
                k: c[k]
                for k in (
                    "seed",
                    "count",
                    "delay",
                    "helper",
                    "marker",
                    "rows",
                    "exported",
                    "retained",
                    "source",
                )
            },
            scores=scores,
        )
        if phase == "matched":
            cases[c["job"]]["proof"].update(variable=c["variable"], logical=c["logical"])
    require(used == set(range(len(times))), "Orphan activity decision")
    return dict(
        slot=slot,
        frequency=frequency,
        lost=info["events_lost"],
        watcher_errors=info["watcher_errors"],
        build=[receipt[k] for k in ("collector", "fixture", "powershell")],
        cases=cases,
    )


def read():
    data = load(LEDGER) if LEDGER.exists() else dict(plan=digest(PLAN), attempts=[])
    require(data["plan"] == digest(PLAN), "Study plan changed")
    if any(a["phase"] == "stress" for a in data["attempts"]):
        require(data.get("follow") == digest(FOLLOW), "Follow-up plan changed")
    if any(a["phase"] == "matched" for a in data["attempts"]):
        require(data.get("matched") == digest(MATCH_PLAN), "Matched plan changed")
    if any(a["phase"] == "holdout" for a in data["attempts"]):
        require(data.get("holdout") == digest(HOLDOUT), "Holdout plan changed")
    return data


def published(phase):
    record = read()
    lines = []
    attempts = 0
    for a in record["attempts"]:
        if a["phase"] != phase:
            continue
        require(a["slot"] == 1 + len(lines), "Missing or reordered attempt")
        attempts += 1
        if a["status"] != "ok":
            require(a["status"] in ("interrupted", "technical"), "Unknown capture result")
            continue
        folder = LOCAL / a["id"]
        require(checks(folder) == a["digests"], "Local study evidence changed")
        s = trial(folder, phase, a["slot"])
        require(
            s["build"] == record[BUILDS.get(phase, "build")],
            "Binary or launcher changed",
        )
        lines.append(encode(dict(attempts=attempts, **s)))
        attempts = 0
    require(len(lines) == SPEC["sessions"] and attempts == 0, "Incomplete study")
    return "".join(lines).encode()


def collect(phase):
    from .study import samples, frozen, followup

    require(phase in PATHS and not PATHS[phase].exists(), "Unknown or already closed series")
    path = PATHS[phase]
    LOCAL.mkdir(exist_ok=True)
    state = read()
    model = None if phase == "train" else frozen()[0]
    build = BUILDS.get(phase, "build")
    if phase == "holdout":
        from .holdout import expanded

        expanded()
        state.setdefault("holdout", digest(HOLDOUT))
    if phase == "matched":
        from .matched import candidate

        candidate()
        state.setdefault("matched", digest(MATCH_PLAN))
    if phase == "stress":
        followup()
        state.setdefault("follow", digest(FOLLOW))
    if phase == "train":
        require(
            not FREEZE.exists()
            and not MODEL.exists()
            and not any(a["phase"] == "test" for a in state["attempts"]),
            "Training closed",
        )
    for a in state["attempts"]:
        if a["status"] == "ok":
            require(checks(LOCAL / a["id"]) == a["digests"], "Local input modified")
    start = sum(a["phase"] == phase and a["status"] == "ok" for a in state["attempts"]) + 1
    for slot in range(start, SPEC["sessions"] + 1):
        token = uuid.uuid4().hex
        attempt = dict(phase=phase, slot=slot, id=token, status="interrupted")
        state["attempts"].append(attempt)
        atomic_json(LEDGER, state)
        print("Windows", phase, slot, flush=True)
        try:
            run_guest("move" + phase.title(), slot, token)
            s = trial(LOCAL / token, phase, slot)
            state.setdefault(build, s["build"])
            require(state[build] == s["build"], "Collector, fixture or launcher changed")
            cases = samples(dict(s, attempts=1), phase, slot, model)
            attempt.update(status="ok", digests=checks(LOCAL / token))
            print(
                "Verified",
                len(cases),
                "processes",
                sum(len(c["windows"]) for c in cases),
                "scores",
                flush=True,
            )
        except Exception as exc:
            attempt.update(status="technical", reason=type(exc).__name__)
            raise
        finally:
            atomic_json(LEDGER, state)
    content = published(phase)
    with path.open("xb") as out:
        out.write(content)
