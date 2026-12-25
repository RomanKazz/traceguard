"""Independent, causal Python replay of the C# context features and the old gate."""

from collections import deque
from pathlib import Path
from ..native_suite import load
from ..study.models import require

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "experiments"
PLAN = DATA / "context.json"
MODEL = DATA / "context_forest.json"
FREEZE = DATA / "context_freeze.json"
DEV = DATA / "context_train.jsonl"
TEST = DATA / "context_test.jsonl"
RESULTS = DATA / "context_results.json"
TABLE = DATA / "context_sessions.csv"
PLAN_DATA = load(PLAN)
NAMES = PLAN_DATA["features"]
CREATE, READ, WRITE, RENAME, DELETE = range(5)


def context(events):
    """Match the most recent read phase and the following writes of each renamed source.

    A read with no later write cannot explain an earlier write. No action
    after a rename can contribute to the snapshot for that rename.
    """
    pending, pairs = {}, {}
    for _, op, src, _, size, flags in events:
        if op in (CREATE, DELETE):
            pending.pop(src, None)
        elif op == RENAME:
            _, read, written = pending.pop(src, (0, 0, 0))
            if written:
                pairs[src] = (read, written, flags)
        else:
            waiting, read, written = pending.get(src, (0, 0, 0))
            if op == READ:
                waiting += size
            elif op == WRITE:
                if waiting:
                    waiting, read, written = 0, waiting, 0
                written += size
            pending[src] = (waiting, read, written)
    n = len(pairs)
    if not n:
        return [0.0] * len(NAMES)
    data = pairs.values()
    return [sum(bool(flags & mask) for _, _, flags in data) / n for mask in (1, 2, 4)] + volumes(
        [(r, w) for r, w, _ in data]
    )


def volumes(pairs):
    """Seven dimensionless inputs for a nonempty group of (bytes read, bytes written)."""
    n = len(pairs)
    delta = [(w - r) / max(w, r) for r, w in pairs if r]
    return [
        len(delta) / n,
        sum(d == 0 for d in delta) / n,
        sum(d < 0 for d in delta) / n,
        sum(d > 0 for d in delta) / n,
        sum(abs(d) for d in delta) / n,
        max(delta) - min(delta) if delta else 0.0,
        sum(max(0, -d) for d in delta) / n,
    ]


def legacy(events, frequency):
    """The original 17 inputs, reconstructed without paths from anonymous operation codes."""
    keys, dests, writes, changed, appended, waiting, paired = (set() for _ in range(7))
    creates = nw = moves = removed = 0
    for _, op, src, dst, _, flags in events:
        keys.add(src)
        if op == WRITE:
            nw += 1
            writes.add(src)
            waiting.add(src)
            continue
        if op == RENAME:
            moves += 1
            dests.add(dst)
            if src in waiting:
                paired.add(src)
            if flags & 1:
                changed.add(src)
                if flags & 2:
                    appended.add(src)
        elif op == CREATE:
            creates += 1
        elif op == DELETE:
            removed += 1
        waiting.discard(src)
    return [
        len(events),
        creates,
        nw,
        moves,
        removed,
        0,
        0,
        len(keys),
        len(dests),
        len(writes),
        1 - len(writes) / nw if nw else 0,
        moves / len(events),
        0,
        (events[-1][0] - events[0][0]) * 1000 / frequency,
        len(changed),
        len(appended),
        len(paired),
    ]


def replay(events, frequency):
    """Yield the same candidate instants to every comparator, including the original forest."""
    require(type(frequency) is int and frequency > 0, "Invalid clock")
    current, old = deque(maxlen=1024), deque(maxlen=512)
    last = -1
    for index, e in enumerate(events):
        require(
            isinstance(e, list) and len(e) == 6 and all(type(x) is int and 0 <= x < 2**53 for x in e),
            "Malformed ETW tuple",
        )
        tick, op, src, dst, size, flags = e
        require(
            last <= tick
            and CREATE <= op <= DELETE
            and src > 0
            and flags <= 7
            and ((op == RENAME and dst > 0 and dst != src) or (op != RENAME and dst == flags == 0))
            and (op in (READ, WRITE) or size == 0),
            "Invalid ETW tuple",
        )
        last = tick
        for history in (current, old):
            while history and tick - history[0][0] > frequency:
                history.popleft()
        current.append(e)
        if op != READ:
            old.append(e)
        if op == RENAME:
            x = legacy(old, frequency)
            if x[-1] >= 2:
                yield index, x, context(current)
