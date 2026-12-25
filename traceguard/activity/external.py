"""Out-of-sample, offline evaluation of the next six REPROD event logs."""

import gzip
import hashlib
import json
import math
from .holdout import expanded
from .window import DATA, ROOT, CHILD, replay
from .study import frozen
from ..collection_v2 import digest
from ..context.evidence import encode, evaluate
from ..context.features import MODEL as CONTEXT, replay as forward
from ..native_suite import load
from ..reprod_input import FREQUENCY, archive_digest, read_recording
from ..study.models import require

LOCAL = ROOT / "recordings/reprod-holdout"
VECTORS = DATA / "reprod_holdout.jsonl.gz"
LOGS = DATA / "reprod_holdout_logs.json"
RESULTS = DATA / "reprod_holdout_results.json"


def vectors(events):
    # The ETW observer only sees auxiliary events after a scoped file operation.
    start = next((i for i, e in enumerate(events) if e[1] < CHILD), len(events))
    files = [e for e in events if e[1] < CHILD]
    return dict(
        events=len(events),
        forward=[[files[i][0], v] for i, _, v in forward(files, FREQUENCY)],
        reverse=[[events[i + start][0], v] for i, v in replay(events[start:], FREQUENCY)],
    )


def source(download=False):
    """Optional raw audit. Only explicitly selected, hash-pinned PML archives are read."""
    from ..reprod_input import fetch_archive

    manifest = load(LOGS)
    require([r["member"] for r in manifest] == expanded()[0]["members"], "Invalid holdout cohort")
    LOCAL.mkdir(parents=True, exist_ok=True)
    with gzip.open(VECTORS, "rb") as stream:
        for record in manifest:
            k = record["member"]
            if download:
                fetch_archive(record, LOCAL)
            file = LOCAL / f"trace-{k}.zip"
            require(
                file.stat().st_size == record["bytes"] and archive_digest(file) == record["sha256"],
                "Different PML archive",
            )
            instances = read_recording(file, expected_size=record["pml_bytes"], activity=True)
            row = dict(member=k, instances=[vectors(e) for e in instances])
            require(encode(row).encode() == stream.readline(), "Different source evidence")
            print("REPROD", k, "совпадает", flush=True)
            del instances, row
        require(not stream.read(1), "Unexpected log")


def decisions(rows, model):
    last = -1
    for tick, x in rows:
        require(
            type(tick) is int
            and last <= tick < 2**53
            and tick >= 0
            and len(x) == len(model["names"])
            and all(type(v) in (float, int) and math.isfinite(v) and 0 <= v <= 2 for v in x),
            "Malformed holdout vector or clock",
        )
        last = tick
        yield evaluate(model["trees"], x) >= model["threshold"]


def assess(row, models):
    instances = row["instances"]
    item = dict(member=row["member"], instances=len(instances), events=sum(r["events"] for r in instances))
    for direction in ("forward", "reverse"):
        item[direction + "_windows"] = sum(len(r[direction]) for r in instances)
    for name, model in models.items():
        key = "forward" if name == "context" else "reverse"
        bits = bytearray()
        times = []
        for r in instances:
            windows = r[key]
            flags = bytes(decisions(windows, model))
            pos = flags.find(b"\x01")
            # Clocks start independently for each instance, even within a single log.
            times.append(
                dict(
                    first_window_s=windows[0][0] / FREQUENCY if windows else None,
                    first_alert_s=windows[pos][0] / FREQUENCY if pos >= 0 else None,
                    first_alert_window=pos + 1 if pos >= 0 else None,
                )
            )
            bits.extend(flags)
        item[name + "_times"] = times
        item[name] = any(bits) if instances else None
        item[name + "_sha256"] = hashlib.sha256(bits).hexdigest()
    for name in ("original", "expanded"):
        item[name + "_combined"] = (item["context"] or item[name]) if instances else None
    return item


def check(write=False):
    plan, model = expanded()
    models = dict(context=load(CONTEXT), original=frozen()[0], expanded=model)
    records = []
    manifest = load(LOGS)
    require([r["member"] for r in manifest] == plan["members"], "Unplanned holdout logs")
    with gzip.open(VECTORS, "rb") as f:
        for k in plan["members"]:
            row = json.loads(f.readline())
            require(row["member"] == k and set(row) == {"member", "instances"}, "Changed log order")
            records.append(assess(row, models))
        require(not f.read(1), "Extra holdout logs")
    valid = [r for r in records if r["instances"]]
    result = dict(
        vectors=digest(VECTORS),
        logs=digest(LOGS),
        known=len(valid),
        records=records,
        totals={k: sum(r[k] for r in valid) for k in (*models, "original_combined", "expanded_combined")},
    )
    if write:
        RESULTS.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(result == load(RESULTS), "Different holdout decisions")
    print(
        "Новые журналы REPROD. Определён процесс", len(valid), "из", len(records), "Сигналы", result["totals"]
    )
    return result
