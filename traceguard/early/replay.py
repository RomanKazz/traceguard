"""Reconstruct local Windows decisions from successful operation completions.

The 17 model inputs keep the reference schema. Time here is measured on the
completion clock, with no fractional event available before OperationEnd.
"""

from collections import defaultdict, deque, Counter
import ntpath

from ..live_ai import LiveFrames
from ..native_suite import load
from ..sequences import read_rows
from ..study.models import require

LIMIT = 512


def confirmed(folder):
    events = defaultdict(list)

    def complete(row, start, end, received):
        events[row["pid"], start].append(
            dict(
                op=row["action"],
                path=row["path"],
                target=row["target_path"],
                image=row["image_path"],
                tick=end,
                received=received,
            )
        )

    ready = load(folder / "transport/ready.json")
    player = LiveFrames(folder.name, ready, early_complete=True, rapid=True, on_completed=complete)
    for frame in read_rows(folder / "transport/frames.jsonl"):
        player.accept(frame)
    require(player.ended and player.stream, "Incomplete ETW evidence")
    # Unlike host inference, this independent audit orders the stream through
    # its actual last timestamp, including the final equal-QPC group. It does
    # not manufacture a tick or score unfinished windows. Windows can still
    # contain PID 4 cache writes made after the last workload exited. They
    # have no Process/Start, cannot match a local instance and cannot score.
    player.stream.ordered_through = player.last_tick
    player.stream.advance(player.last_tick, early_complete=True)
    check_tail(player.stream.windows)
    return events, ready["qpc_frequency"]


def check_tail(windows):
    for (pid, start, _), window in windows.items():
        require(
            pid == 4
            and start == -1
            and window["items"]
            and all(
                item["action"] == "write"
                and item["process"] is None
                and item["done"]
                and item["status"] == 0
                and not item["ambiguous"]
                for item in window["items"]
            ),
            "Incomplete ETW evidence at end of recording",
        )


def inputs(history, frequency):
    counts = Counter()
    paths, writes, targets, changed, appended, paired, available = (
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
    )
    for e in history:
        path, op, dest = e["path"], e["op"], e["target"]
        paths.add(path)
        counts[op] += 1
        if op == "write":
            writes.add(path)
            available.add(path)
        elif op == "rename":
            targets.add(dest)
            if path in available:
                paired.add(path)
            available.discard(path)
            if ntpath.splitext(dest)[1] != ntpath.splitext(path)[1]:
                changed.add(path)
                if dest.startswith(path + "."):
                    appended.add(path)
        else:
            available.discard(path)
    n = len(history)
    return [
        n,
        counts["create"],
        counts["write"],
        counts["rename"],
        counts["delete"],
        0,
        0,
        len(paths),
        len(targets),
        len(writes),
        1 - len(writes) / counts["write"] if writes else 0,
        counts["rename"] / n,
        0,
        (history[-1]["tick"] - history[0]["tick"]) * 1000 / frequency,
        len(changed),
        len(appended),
        len(paired),
    ]


def candidates(events, frequency, width_ms=1000, min_files=2):
    recent = deque(maxlen=LIMIT)
    for event in events:
        while recent and (event["tick"] - recent[0]["tick"]) * 1000 > frequency * width_ms:
            recent.popleft()
        recent.append(event)
        if event["op"] == "rename":
            values = inputs(recent, frequency)
            if values[-1] >= min_files:
                yield event, values


def scores(forest, vectors):
    if not vectors:
        return []
    import numpy as np

    # scikit-learn casts the test matrix to float32 before comparing tree splits.
    return forest.predict_proba(np.asarray(vectors, dtype=np.float32))[:, 1].tolist()


def audit(folder, forest, model_hash, approved=None):
    """Match every published decision to its process, exact features and forest.

    approved contains independent final per-file checks used to audit positive
    attestations. It never simulates success in place of a failed live check.
    """
    import math
    from ..collection_v2 import digest

    approved = approved or {}
    ready = load(folder / "transport/ready.json")
    collector = load(folder / "collector-summary.json")
    consumer = load(folder / "consumer-summary.json")
    require(
        ready["local_forest"]
        == collector["local_forest"]
        == consumer["local_forest"]
        == model_hash
        == digest(folder / "forest.json"),
        "Wrong portable model",
    )
    require(
        consumer["flush_ms"] == collector["flush_ms"] == ready["flush_ms"]
        and collector["flushes"] > 0
        and ready["tick_interval_ms"] == 20
        and collector["events_lost"] == 0
        and not collector["failure"]
        and not consumer["predictions_revoked"],
        "Invalid local run settings",
    )
    events, frequency = confirmed(folder)
    records = read_rows(folder / "early-decisions.jsonl")
    times = load(folder / "early-publication.json")
    expect = []
    for (pid, start), history in events.items():
        for event, vec in candidates(history, frequency):
            expect.append((event["received"], pid, start, event, vec))
    expect.sort(key=lambda t: t[0])
    require(
        len(records) == len(times) == len(expect) == collector["local_scores"],
        "Missing or repeated local decision",
    )
    probs = scores(forest, [e[-1] for e in expect])
    previous = ready["ready_qpc"]
    for i, (r, actual, (received, pid, start, e, x), prob) in enumerate(
        zip(records, times, expect, probs), 1
    ):
        require(
            (r["id"], r["pid"], r["start"], r["image"], r["path"], r["target"], r["completed"], r["received"])
            == (i, pid, start, e["image"], e["path"], e["target"], e["tick"], received),
            "Wrong evidence at decision " + str(i),
        )
        require(
            start <= r["completed"] <= received <= r["decided"] <= actual <= collector["end_qpc"]
            and previous <= received,
            "Backwards local clock",
        )
        previous = actual
        require(
            r["features"] == x and math.isfinite(r["score"]) and abs(r["score"] - prob) < 1e-12,
            "Local inputs or score differ from Python at decision " + str(i),
        )
        if r["verified"]:
            require(
                (pid, start) in approved
                and r["path"] in approved[pid, start]
                and r["target"] == r["path"] + ".md",
                "Unconfirmed exemption",
            )
        require(
            type(r["verified"]) is bool and r["alert"] is bool(prob >= 0.5 and not r["verified"]),
            "Incorrect local decision",
        )
        r["published"] = actual
    return records, events
