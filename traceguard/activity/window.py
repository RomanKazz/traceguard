"""Bounded causal channel for writes to recently renamed destinations."""

from collections import deque
from dataclasses import dataclass

from ..context.features import DATA, ROOT, NAMES as BASE, CREATE, READ, WRITE, RENAME, DELETE
from ..native_suite import load
from ..study.models import require

PLAN = DATA / "activity.json"
SPEC = load(PLAN)
NAMES = BASE + SPEC["extra"]
CHILD, SET, REMOVE = range(5, 8)
LIMIT = SPEC["limits"]
LOCAL = ROOT / "recordings" / SPEC["id"]
TRAIN = DATA / "activity_train.jsonl"
TEST = DATA / "activity_test.jsonl"
MODEL = DATA / "activity_forest.json"
FREEZE = DATA / "activity_freeze.json"
RESULTS = DATA / "activity_results.json"
FOLLOW = DATA / "activity_stress.json"
STRESS = DATA / "activity_stress.jsonl"
MATCH_PLAN = DATA / "activity_matched.json"
MATCH = DATA / "activity_matched.jsonl"
MIXED = DATA / "activity_mixed_forest.json"
MIX_LOCK = DATA / "activity_mixed_freeze.json"
HOLDOUT = DATA / "activity_holdout.json"
EXPANDED = DATA / "activity_expanded_forest.json"
EXPANDED_LOCK = DATA / "activity_expanded_freeze.json"
PATHS = {
    "train": TRAIN,
    "test": TEST,
    "stress": STRESS,
    "matched": MATCH,
    "holdout": DATA / "activity_holdout.jsonl",
}


@dataclass
class Transfer:
    read: int = 0
    peak: int = 0
    reads: int = 0
    before: bool = False
    source: int = 0
    flags: int = 0
    first: int = -1
    written: int = 0
    writes: int = 0


def features(rows, seen):
    """First ten inputs have the same units as PairContext. All aggregates are dimensionless."""
    n = len(rows)
    changed = [(r.written - r.read) / max(r.written, r.read) for r in rows if r.read]

    def spread(values):
        return (max(values) - min(values)) / max(values) if values else 0.0

    return [
        *(sum(bool(r.flags & mask) for r in rows) / n for mask in (1, 2, 4)),
        len(changed) / n,
        sum(v == 0 for v in changed) / n,
        sum(v < 0 for v in changed) / n,
        sum(v > 0 for v in changed) / n,
        sum(abs(v) for v in changed) / n,
        max(changed) - min(changed) if changed else 0.0,
        sum(max(0.0, -v) for v in changed) / n,
        sum(r.before for r in rows) / n,
        sum(r.reads > 1 for r in rows) / n,
        sum(r.writes > 1 for r in rows) / n,
        sum(r.peak / r.read for r in rows if r.read) / n,
        sum(max(0.0, (r.peak - r.written) / r.peak) for r in rows if r.peak) / n,
        spread([r.read for r in rows if r.read]),
        spread([r.written for r in rows]),
        *(float(k in seen) for k in (CHILD, SET, REMOVE)),
    ]


def snapshot(history):
    """Reconstruct only from the retained prefix. A recreated destination is a different file."""
    paths, seen = {}, set()
    for i, (_, op, src, dst, size, flags) in enumerate(history):
        if op >= CHILD:
            seen.add(op)
        elif op in (CREATE, DELETE):
            paths.pop(src, None)
        elif op == RENAME:
            prev = paths.pop(src, None)
            # Do not transfer a stale read across a write or a second rename.
            item = prev if prev and not prev.source and not prev.written else Transfer()
            item.before = item.read > 0
            item.source, item.flags = src, flags
            paths[dst] = item
        elif op == READ and size:
            item = paths.get(src)
            if item is None:
                item = paths[src] = Transfer()
            if not item.written:
                item.read += size
                item.peak = max(item.peak, size)
                item.reads += 1
        elif op == WRITE and size:
            item = paths.get(src)
            if not item or not item.source:
                paths.pop(src, None)
                continue
            if not item.written:
                item.first = i
            item.written += size
            item.writes += 1
    current = paths.get(history[-1][2])
    if not current or current.first != len(history) - 1:
        return None
    used = {current.source}
    rows = []
    for item in sorted((p for p in paths.values() if p.written), key=lambda p: -p.first):
        if item.source not in used:
            used.add(item.source)
            rows.append(item)
            if len(rows) == LIMIT["max_prior"]:
                break
    return features(rows, seen) if len(rows) >= LIMIT["min_prior"] else None


def replay(events, frequency):
    """One evaluation at most per move, on the first successful nonempty destination write."""
    require(type(frequency) is int and 0 < frequency < 2**53, "Unknown activity clock")
    history = deque()
    moves = {}
    last = -1
    for i, e in enumerate(events):
        require(
            isinstance(e, list) and len(e) == 6 and all(type(v) is int and 0 <= v < 2**53 for v in e),
            "Malformed activity event",
        )
        tick, op, src, dst, size, flags = e
        require(
            last <= tick
            and op <= REMOVE
            and flags <= 7
            and ((src > 0) == (op < CHILD))
            and (op in (READ, WRITE) or size == 0)
            and ((dst > 0 and dst != src) if op == RENAME else (dst == flags == 0)),
            "Invalid activity fields",
        )
        last = tick
        while history and (len(history) >= LIMIT["events"] or tick - history[0][0] > frequency):
            first = history.popleft()
            if first[1] == RENAME and moves.get(first[3]) is first:
                moves.pop(first[3])
        history.append(e)
        if op in (CREATE, DELETE, RENAME):
            moves.pop(src, None)
            if op == RENAME:
                moves[dst] = e
        elif op == WRITE and size and moves.pop(src, None) is not None:
            v = snapshot(history)
            if v is not None:
                yield i, v
