"""Passive write batches. No rename, name, PID or label is a model input."""

from collections import deque
import json

from .features import CREATE, READ, WRITE, DELETE, DATA, DEV, NAMES, PLAN_DATA, volumes
from .evidence import evaluate, inspect_trees, tasks
from .learn import calibrate, fit
from ..collection_v2 import digest
from ..native_suite import load
from ..study.models import require

MODEL = DATA / "writes_forest.json"
PLAN = DATA / "writes.json"
COUNT = 8
HISTORY = 1024


def replay(events, frequency):
    """One stream per process instance. Emit (index, vector) only on a completed write."""
    require(type(frequency) is int and frequency > 0, "Invalid write clock")
    history = deque(maxlen=HISTORY)
    batch = {}
    last = -1
    for i, e in enumerate(events):
        require(isinstance(e, (list, tuple)) and len(e) == 6, "Malformed write tuple")
        tick, op, src, _, size, _ = e
        require(
            type(tick) is int
            and 0 <= tick < 2**53
            and tick >= last
            and type(op) is int
            and 0 <= op <= 7
            and type(size) is int
            and 0 <= size < 2**53
            and type(src) is int
            and (0 < src < 2**53 if op < 5 else src == 0)
            and (op in (READ, WRITE) or not size),
            "Invalid write event",
        )
        last = tick
        if op not in (CREATE, READ, WRITE, DELETE) or (op in (READ, WRITE) and not size):
            continue
        while history and tick - history[0][0] > frequency:
            history.popleft()
        if op in (CREATE, DELETE):
            batch.pop(src, None)
        if op == WRITE:
            # Exclude an initial fill and adjacent chunks of the same stream.
            # A read or a write to another file starts a separate pass.
            read, initial, previous = 0, False, None
            for _, kind, key, amount in reversed(history):
                if kind == WRITE and previous is None:
                    previous = key
                if key != src:
                    continue
                if kind != READ:
                    initial = kind in (CREATE, DELETE)
                    break
                read += amount
            if read or (not initial and previous != src):
                batch = {key: v for key, v in batch.items() if tick - v[0] <= frequency}
                batch.setdefault(src, (tick, read, size))
                if len(batch) == COUNT:
                    yield i, volumes([(r, w) for _, r, w in batch.values()])
                    batch.clear()
        history.append((tick, op, src, size))


def rule(v):
    return 1.0 if v[0] < 0.5 else v[-1]


def train():
    """Only original development tasks. Hold out both versions of each task across all sessions."""
    cases = []
    for line in DEV.read_text(encoding="utf-8").splitlines():
        session = json.loads(line)
        for job, (group, y, *_) in tasks("train", session["slot"]).items():
            events = session["cases"][job]["events"]
            windows = [dict(x=v) for _, v in replay(events, session["frequency"])]
            cases.append(dict(group=group, y=y, windows=windows))
    scores, baseline = [], []
    for group in range(len(PLAN_DATA["train"])):
        trees = fit([c for c in cases if c["group"] != group], forest_only=True)
        for c in cases:
            if c["group"] == group:
                xs = [w["x"] for w in c["windows"]]
                scores.append((c["y"], max((evaluate(trees, v) for v in xs), default=0)))
                baseline.append((c["y"], max(map(rule, xs), default=0)))
    return dict(
        version=4,
        names=NAMES[3:],
        paths=COUNT,
        train=digest(DEV),
        threshold=calibrate(scores, fp_cost=2),
        rule=calibrate(baseline, fp_cost=2),
        trees=fit(cases, forest_only=True),
    )


def frozen():
    plan, model = load(PLAN), load(MODEL)
    require(
        digest(MODEL) == plan["model"]
        and model["train"] == digest(DEV)
        and model["version"] == 4
        and model["paths"] == COUNT
        and model["names"] == NAMES[3:]
        and all(model[k] in PLAN_DATA["cutoffs"] for k in ("threshold", "rule")),
        "Changed write model",
    )
    inspect_trees(model["trees"], 100, 5, len(NAMES) - 3)
    return model
