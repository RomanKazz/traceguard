"""Independent, benign-only challenge. No training. The default check is offline."""

import argparse
from collections import Counter
import json
import re
import uuid

from .evidence import evaluate, original, encode
from .features import ROOT, DATA, MODEL, FREEZE, RENAME, WRITE, replay
from .learn import rule_volume
from ..collection_v2 import digest
from ..early.public import score
from ..native_suite import load
from ..study.models import require

PLAN = DATA / "benign_transfer.json"
EVENTS = DATA / "benign_transfer_events.jsonl"
RESULTS = DATA / "benign_transfer_results.json"
LOCAL = ROOT / "recordings/benign-transfer-v1"
LOG = LOCAL / "attempts.json"
PROTOCOL = load(PLAN)
JOBS = PROTOCOL["native"] + PROTOCOL["conversions"]
METHODS = ("previous", "forest", "volume")
HEX = re.compile("[a-f0-9]{64}")


def frozen():
    require(
        digest(MODEL) == PROTOCOL["context_model_sha256"]
        and digest(FREEZE) == PROTOCOL["freeze_sha256"]
        and digest(DATA / "early_forest.json") == PROTOCOL["original_model_sha256"],
        "Unexpected control models or thresholds",
    )
    return load(MODEL), load(FREEZE)["thresholds"]


def read_trial(folder, slot):
    """Match launcher intervals and process generations before discarding PIDs and absolute time."""
    batch = load(folder / "cases.json")
    info = load(folder / "collector-summary.json")
    require(
        batch["phase"] == "benign"
        and batch["slot"] == slot
        and batch["plan"] == digest(PLAN)
        and info["local_forest"] == PROTOCOL["original_model_sha256"]
        and info["context_forest"] == PROTOCOL["context_model_sha256"]
        and info["events_lost"] == info["exported_events"] == 0
        and not info["failure"]
        and not info["session_still_active"]
        and info["flush_ms"] == 25,
        "Invalid control study session",
    )
    require(
        len(batch["cases"]) == len(JOBS) and {c["job"] for c in batch["cases"]} == set(JOBS),
        "Incomplete controls",
    )

    def lines(name):
        return [json.loads(line) for line in (folder / name).read_text(encoding="utf-8-sig").splitlines()]

    streams = lines("context-events.jsonl")
    decisions = lines("early-decisions.jsonl")
    published = load(folder / "early-publication.json")
    require(info["local_scores"] == len(decisions) == len(published), "Missing control decisions")
    used, cases = set(), {}
    frequency = info["qpc_frequency"]
    for c in batch["cases"]:
        name = c["job"]
        require(
            c["verified"] is True
            and c["count"] == PROTOCOL["counts"][slot - 1]
            and info["ready_qpc"] <= c["begin"] <= c["end"] <= info["end_qpc"],
            "Unverified output or clock",
        )
        matches = [s for s in streams if s["pid"] == c["pid"] and c["begin"] <= s["start"] <= c["end"]]
        require(len(matches) == 1 and matches[0]["events"], "Missing or ambiguous process for " + name)
        stream = matches[0]
        events = stream["events"]
        begin = events[0][0]
        require(stream["start"] <= begin <= events[-1][0] <= info["end_qpc"], "Unexpected event times")
        normalized = [[e[0] - begin, *e[1:]] for e in events]
        rows = [r for r in decisions if r["pid"] == stream["pid"] and r["start"] == stream["start"]]
        windows = list(replay(normalized, frequency))
        require(len(rows) == len(windows), "Inconsistent alert counts for " + name)
        scores = []
        for (i, x, v), r in zip(windows, rows):
            require(
                not r["verified"]
                and r["id"] not in used
                and i == r["index"]
                and events[i][0] == r["completed"]
                and r["completed"] <= r["received"] <= r["decided"] <= published[r["id"] - 1]
                and x == r["features"]
                and len(r["vector"]) == len(v)
                and all(abs(a - b) < 1e-12 for a, b in zip(v, r["vector"])),
                "Inconsistent control inputs",
            )
            scores.append([i, r["score"], r["priority"], r["priorityAlert"]])
            used.add(r["id"])
        cases[name] = dict(events=normalized, scores=scores, program=c["program"], output=c.get("receipt"))
    require(used == set(range(1, len(published) + 1)), "Unattributed prediction in controls")
    return dict(
        slot=slot,
        frequency=frequency,
        lost=info["events_lost"],
        watcher_errors=info["watcher_errors"],
        build=[batch[k] for k in ("collector", "fixture", "powershell")],
        cases=cases,
    )


def evaluate_session(sample, slot, model, cutoffs):
    """Independently verify every recorded score. A correctly observed run can have zero windows."""
    cases = sample["cases"]
    require(
        set(sample) == {"slot", "frequency", "lost", "watcher_errors", "build", "cases"}
        and sample["slot"] == slot
        and sample["lost"] == 0
        and set(cases) == set(JOBS)
        and type(sample["watcher_errors"]) is int
        and sample["watcher_errors"] >= 0
        and len(sample["build"]) == 3
        and all(HEX.fullmatch(v) for v in sample["build"]),
        "Invalid anonymized controls",
    )
    require(cases["csv_atomic"]["output"] == cases["csv_staging"]["output"], "CSV outputs differ")
    for name in JOBS:
        case = cases[name]
        events = case["events"]
        require(
            set(case) == {"events", "scores", "program", "output"}
            and HEX.fullmatch(case["program"])
            and (HEX.fullmatch(case["output"]) if name in PROTOCOL["conversions"] else case["output"] is None)
            and 0 < len(events) <= 16384
            and events[0][0] == 0,
            "Invalid process evidence",
        )
        windows = list(replay(events, sample["frequency"]))
        ops = Counter(e[1] for e in events)
        if name in PROTOCOL["conversions"]:
            require(ops[WRITE] > 0, "Missing write events for " + name)
            require(ops[RENAME] == PROTOCOL["counts"][slot - 1], "Missing verified renames for " + name)
        require(len(windows) == len(case["scores"]), "Unexpected control window count")
        positives = Counter()
        for (i, x, v), (index, old, new, alert) in zip(windows, case["scores"]):
            a = score(original(), x)
            b = evaluate(model["trees"], v)
            require(
                index == i
                and abs(old - a) < 1e-12
                and abs(new - b) < 1e-12
                and alert is (b >= cutoffs["forest"]),
                "Windows and Python scores differ",
            )
            positives["previous"] += a >= 0.5
            positives["forest"] += alert
            positives["volume"] += rule_volume(v) >= cutoffs["volume"]
        yield dict(
            slot=slot,
            job=name,
            operations=len(events),
            writes=ops[WRITE],
            windows=len(windows),
            **{k: positives[k] > 0 for k in METHODS},
        )


def collect(single=False):
    from .capture import run_guest, checksums
    from ..live_ai import atomic_json

    model, cutoffs = frozen()
    LOCAL.mkdir(exist_ok=True, parents=True)
    state = load(LOG) if LOG.exists() else dict(plan=digest(PLAN), attempts=[])
    require(not EVENTS.exists() and state["plan"] == digest(PLAN), "This series has closed or changed")
    done = [r for r in state["attempts"] if r["status"] == "ok"]
    for entry in done:
        require(entry["digests"] == checksums(LOCAL / entry["id"]), "Stored control receipts changed")
    for slot in range(len(done) + 1, PROTOCOL["sessions"] + 1):
        token = uuid.uuid4().hex
        attempt = dict(slot=slot, id=token, status="interrupted")
        state["attempts"].append(attempt)
        atomic_json(LOG, state)
        try:
            print("Control session", slot, flush=True)
            run_guest("benign", slot, token)
            sample = read_trial(LOCAL / token, slot)
            list(evaluate_session(sample, slot, model, cutoffs))
            state.setdefault("build", sample["build"])
            require(state["build"] == sample["build"], "Control binaries changed")
            attempt.update(status="ok", digests=checksums(LOCAL / token))
            print("Verified", len(sample["cases"]), "control jobs", flush=True)
        except Exception as exc:
            attempt.update(status="technical", reason=type(exc).__name__)
            raise
        finally:
            atomic_json(LOG, state)
        if single:
            return


def release():
    from .capture import checksums

    state = load(LOG)
    require(state["plan"] == digest(PLAN), "Changed controls plan")
    data = []
    for a in state["attempts"]:
        if a["status"] != "ok":
            continue
        folder = LOCAL / a["id"]
        require(a["digests"] == checksums(folder), "Private control evidence changed")
        sample = read_trial(folder, a["slot"])
        require(sample["build"] == state["build"], "Mismatched control build")
        # No machine names, timestamps, PIDs, arguments or file paths.
        data.append(encode(sample))
    require(len(data) == PROTOCOL["sessions"], "Incomplete control collection")
    return "".join(data).encode("utf-8")


def summarize(items):
    return dict(
        processes=len(items),
        observed_events=sum(r["operations"] for r in items),
        no_attributed_write=sum(not r["writes"] for r in items),
        scored=sum(bool(r["windows"]) for r in items),
        windows=sum(r["windows"] for r in items),
        false_alerts={method: sum(r[method] for r in items) for method in METHODS},
    )


def report(*, publish=False, local=False):
    model, cutoffs = frozen()
    data = release() if publish else EVENTS.read_bytes()
    if local and not publish:
        require(release() == data, "Numeric data differ from receipts")
    sessions = [json.loads(line) for line in data.splitlines()]
    require(len(sessions) == PROTOCOL["sessions"], "Lost control sessions")
    processes = []
    for i, session in enumerate(sessions, 1):
        processes.extend(evaluate_session(session, i, model, cutoffs))
        require(
            session["build"] == sessions[0]["build"]
            and all(
                session["cases"][name]["program"] == sessions[0]["cases"][name]["program"] for name in JOBS
            ),
            "Workload or collector binaries changed",
        )
    if publish:
        EVENTS.write_bytes(data)
    result = dict(
        plan_sha256=digest(PLAN),
        events_sha256=digest(EVENTS),
        sessions=len(sessions),
        lost=sum(s["lost"] for s in sessions),
        watcher_errors=sum(s["watcher_errors"] for s in sessions),
        overall=summarize(processes),
        groups={
            kind: summarize([r for r in processes if r["job"] in PROTOCOL[kind]])
            for kind in ("native", "conversions")
        },
        by_job={job: summarize([r for r in processes if r["job"] == job]) for job in JOBS},
        alerts_by_session=[
            {k: [r["job"] for r in processes if r["slot"] == i and r[k]] for k in METHODS}
            for i in range(1, len(sessions) + 1)
        ],
    )
    if publish:
        RESULTS.write_bytes((json.dumps(result, allow_nan=False, indent=2) + "\n").encode())
    else:
        require(load(RESULTS) == result, "Benign transfer results changed")
    print(
        "Обычные задания Windows. Запусков",
        result["overall"]["processes"],
        "с оценками",
        result["overall"]["scored"],
        "ложных тревог",
        result["overall"]["false_alerts"],
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "collect", "report"))
    parser.add_argument("--local", action="store_true", help="сверить первичные квитанции Windows")
    args = parser.parse_args()
    if args.command == "collect":
        collect()
    else:
        report(publish=args.command == "report", local=args.local)


if __name__ == "__main__":
    main()
