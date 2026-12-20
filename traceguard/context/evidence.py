"""Anonymous event release and verification, independent of .NET and sklearn."""

from collections import defaultdict
from functools import lru_cache
import json
import math
import struct

from .features import PLAN_DATA, DATA, MODEL, NAMES, RENAME, WRITE, replay
from ..collection_v2 import digest
from ..early.public import score as original_score
from ..native_suite import load
from ..study.models import require


def encode(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"


def sanitize(folder):
    """Only numeric, process-relative evidence leaves the local recording."""
    batch = load(folder / "cases.json")
    info = load(folder / "collector-summary.json")
    published = load(folder / "early-publication.json")

    def rows(name):
        return [json.loads(s) for s in (folder / name).read_text(encoding="utf-8-sig").splitlines()]

    signals = defaultdict(list)
    for r in rows("early-decisions.jsonl"):
        signals[r["pid"], r["start"]].append(r)
    streams = rows("context-events.jsonl")
    cases = {}
    for c in batch["cases"]:
        (stream,) = [
            s
            for s in streams
            if s["pid"] == c["pid"]
            and s["start"] <= c["begin"]
            and s["events"]
            and s["events"][0][0] <= c["begin"] <= s["events"][-1][0]
        ]
        events = stream["events"]
        frequency = info["qpc_frequency"]
        require(
            frequency == c["frequency"]
            and info["ready_qpc"] <= stream["start"] <= events[0][0]
            and c["last"] <= info["end_qpc"],
            "Clock or instance mismatch",
        )
        start = events[0][0]
        stop = max(i for i, e in enumerate(events) if e[1] == RENAME)
        safe_events = [
            [t - start, op, source, target, volume, flags]
            for t, op, source, target, volume, flags in events[: stop + 1]
        ]
        safe_scores = [
            [
                r["index"],
                r["score"],
                r["priority"],
                r["priorityAlert"],
                r["received"] - start,
                r["decided"] - start,
                published[r["id"] - 1] - start,
            ]
            for r in signals[c["pid"], stream["start"]]
        ]
        cases[c["job"]] = dict(
            count=c["count"],
            delay=c["delay"],
            preserved=c["preserved"],
            seed=c["seed"],
            begin=c["begin"] - start,
            first=c["first"] - start,
            last=c["last"] - start,
            events=safe_events,
            scores=safe_scores,
        )
    return dict(
        slot=batch["slot"],
        frequency=info["qpc_frequency"],
        lost=info["events_lost"],
        watcher_errors=info["watcher_errors"],
        cases=cases,
    )


@lru_cache(maxsize=1)
def original():
    path = DATA / "early_forest.json"
    require(digest(path) == PLAN_DATA["original_model_sha256"], "Original forest changed")
    return load(path)["trees"]


def evaluate(trees, x):
    """Float32 comparisons as in sklearn and the Windows evaluator."""
    fmt = f"<{len(x)}f"
    v = struct.unpack(fmt, struct.pack(fmt, *x))
    total = 0.0
    for tree in trees:
        node = tree[0]
        while len(node) > 1:
            node = tree[node[2] if v[node[0]] <= node[1] else node[3]]
        total += node[0]
    return total / len(trees)


def inspect_model(m):
    require(
        m["version"] == 2
        and m["names"] == NAMES
        and m["threshold"] in PLAN_DATA["cutoffs"]
        and len(m["trees"]) == PLAN_DATA["model"]["trees"],
        "Unexpected context model",
    )
    inspect_trees(m["trees"], PLAN_DATA["model"]["trees"], PLAN_DATA["model"]["max_depth"], len(NAMES))


def inspect_trees(trees, count, depth, width):
    require(len(trees) == count, "Invalid number of trees")
    for tree in trees:
        require(0 < len(tree) < 2 ** (depth + 1), "Invalid context tree length")
        levels = {0: 0}
        for i, node in enumerate(tree):
            require(i in levels and levels[i] <= depth, "Unreachable or too deep")
            require(
                (len(node) == 1 and type(node[0]) in (int, float) and 0 <= node[0] <= 1)
                or (
                    len(node) == 4
                    and type(node[0]) is int
                    and 0 <= node[0] < width
                    and type(node[1]) in (int, float)
                    and math.isfinite(node[1])
                    and all(type(j) is int and i < j < len(tree) for j in node[2:])
                ),
                "Invalid context tree node",
            )
            for child in node[2:]:
                require(child not in levels, "Shared tree node")
                levels[child] = levels[i] + 1


def tasks(phase, slot):
    p = PLAN_DATA
    result = {}
    for i, pair in enumerate(p[phase]):
        for y, job in enumerate(pair):
            result[job] = (
                i,
                y,
                p["counts"][(slot + i) % len(p["counts"])],
                p["pace_ms"][(slot - 1 + 3 * i) % len(p["pace_ms"])],
                p["seed"] + 100 * slot + i + 10000 * (phase == "test"),
            )
    return result


def verify_session(session, phase, slot, model=None):
    if phase == "test" and model is None:
        model = load(MODEL)
        inspect_model(model)
    fields = {"slot", "frequency", "lost", "watcher_errors", "cases"}
    require(
        set(session) in (fields, fields | {"attempts"})
        and all(type(session[k]) is int for k in fields - {"cases"}),
        "Unexpected session data",
    )
    freq = session["frequency"]
    require(
        session["slot"] == slot and session["lost"] == 0 and session["watcher_errors"] >= 0,
        "Missing or invalid ETW session",
    )
    expected = tasks(phase, slot)
    require(set(session["cases"]) == set(expected), "Missing or extra case")
    result = []
    for job, c in session["cases"].items():
        scalar = {"count", "delay", "preserved", "seed", "begin", "first", "last"}
        require(
            set(c) == scalar | {"events", "scores"}
            and all(type(c[k]) is int and 0 <= c[k] < 2**53 for k in scalar),
            "Unexpected case data",
        )
        group, y, n, pace, seed = expected[job]
        require(
            (c["count"], c["delay"], c["preserved"], c["seed"]) == (n, pace, n * (1 - y), seed),
            "Incorrect case outcome or schedule",
        )
        events = c["events"]
        require(
            events
            and events[0][0] == 0
            and 0 <= c["begin"] <= c["first"] <= c["last"]
            and events[-1][0] <= c["last"]
            and events[-1][1] == RENAME,
            "Inconsistent case clocks",
        )
        renames = [e for e in events if e[1] == RENAME]
        writes = {e[2] for e in events if e[1] == WRITE and e[0] >= c["first"] and e[4] > 0}
        require(
            len(renames) == n == len({e[2] for e in renames})
            and writes == {e[2] for e in renames}
            and renames[0][0] >= c["first"],
            "Incomplete operations",
        )
        candidates = list(replay(events, freq))
        require(len(candidates) == len(c["scores"]), "Unaccounted model evaluations")
        windows = []
        last = 0
        for (index, x, v), row in zip(candidates, c["scores"]):
            i, base, new, alert, received, decided, published = row
            require(
                type(base) in (float, int)
                and 0 <= base <= 1
                and all(type(k) is int and 0 <= k < 2**53 for k in (i, received, decided, published))
                and index == i
                and last <= received <= decided <= published
                and events[i][0] <= received
                and abs(original_score(original(), x) - base) < 1e-12,
                "Incorrect original score or time",
            )
            if phase == "test":
                require(
                    type(alert) is bool
                    and type(new) in (float, int)
                    and abs(evaluate(model["trees"], v) - new) < 1e-12
                    and alert == (new >= model["threshold"]),
                    "Incorrect context score or threshold",
                )
            else:
                require(new is None and alert is None, "Training must be collected without a fitted model")
            last = published
            windows.append(dict(x=v, old=x, base=base, score=new, alert=alert, published=published))
        result.append(
            dict(
                session=slot,
                group=group,
                job=job,
                y=y,
                windows=windows,
                first=c["first"],
                end=c["last"],
                frequency=freq,
            )
        )
    return result


def corpus(path, phase):
    sessions = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    require(len(sessions) == PLAN_DATA[phase + "_sessions"], "Incomplete study")
    require(all(type(s.get("attempts")) is int and s["attempts"] >= 1 for s in sessions), "Missing attempts")
    model = load(MODEL) if phase == "test" else None
    if model is not None:
        inspect_model(model)
    return [case for slot, s in enumerate(sessions, 1) for case in verify_session(s, phase, slot, model)]
