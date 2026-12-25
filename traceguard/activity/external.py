"""Replay the two held-out REPROD cohorts. Each identified log counts once."""

import csv
import gzip
import hashlib
import io
import json
import math
import re
from .holdout import expanded
from .window import DATA, ROOT, CHILD, replay
from .study import frozen
from ..collection_v2 import digest
from ..context.evidence import encode, evaluate
from ..context.features import MODEL as CONTEXT, FREEZE as FORWARD_LOCK, RENAME, WRITE, replay as forward
from ..context.learn import rule_volume
from ..native_suite import load
from ..reprod_input import FREQUENCY, archive_digest, read_recording
from ..study.models import require

PLAN = DATA / "reprod_validation.json"
TABLE = DATA / "reprod_timing.csv"
LOGS = DATA / "reprod_holdout_logs.json"


def cohort(series):
    """Keep the original six and the next twelve separate, including their provenance."""
    require(series in ("holdout", "validation"), "Unknown external series")
    if series == "holdout":
        return expanded()[0]["members"]
    plan = load(PLAN)
    ids = plan["members"]
    require(
        all(digest(DATA / file) == expected for file, expected in plan["inputs"].items())
        and ids == load(DATA / "reprod_extension.json")["members"][37:49]
        and ids == load(DATA / "reprod_capture.json")["unavailable"][6:18]
        and len(set(ids)) == 12
        and not set(ids).intersection(expanded()[0]["members"])
        and [row["member"] for row in plan["archives"]] == ids,
        "Changed evaluation plan or overlapping recordings",
    )
    return ids


def manifest(series):
    ids = cohort(series)
    entries = load(DATA / f"reprod_{series}_logs.json")
    require(
        [x["member"] for x in entries] == ids
        and len({x["sha256"] for x in entries}) == len(ids)
        and all(re.fullmatch("[0-9a-f]{64}", x["sha256"]) for x in entries),
        "Changed recording order or identity",
    )
    if series == "validation":
        plan = load(PLAN)
        require(
            all(
                dict(expected, sha256=actual["sha256"]) == actual
                for expected, actual in zip(plan["archives"], entries)
            ),
            "Archive differs from the predeclared metadata",
        )
    return entries


def vectors(events):
    # The ETW observer only sees auxiliary events after a scoped file operation.
    start = next((i for i, e in enumerate(events) if e[1] < CHILD), len(events))
    files = [e for e in events if e[1] < CHILD]
    return dict(
        events=len(events),
        forward=[[files[i][0], v] for i, _, v in forward(files, FREQUENCY)],
        reverse=[[events[i + start][0], v] for i, v in replay(events[start:], FREQUENCY)],
    )


def operation_counts(events):
    """Count shared normalized path keys within a process. No time or order constraint."""
    writes = renames = 0
    written, moved = set(), set()
    for _, op, src, dst, size, _ in events:
        if op == WRITE and size > 0:
            written.add(src)
            writes += 1
        elif op == RENAME:
            moved.update((src, dst))
            renames += 1
    return dict(writes=writes, renames=renames, shared_paths=len(written & moved))


def read_source(file, record, *, operations):
    require(
        file.stat().st_size == record["bytes"] and archive_digest(file) == record["sha256"],
        "Different PML archive",
    )
    rows = []
    for events in read_recording(file, expected_size=record["pml_bytes"], activity=True):
        item = vectors(events)
        if operations:
            item.update(operation_counts(events))
        rows.append(item)
    return dict(member=record["member"], instances=rows)


def source(download=False, *, series="holdout"):
    """Read only explicitly selected, hash-pinned PML archives, one at a time."""
    from ..reprod_input import fetch_archive

    logs = manifest(series)
    folder = ROOT / f"recordings/reprod-{series}"
    folder.mkdir(parents=True, exist_ok=True)
    with gzip.open(DATA / f"reprod_{series}.jsonl.gz", "rb") as stream:
        for record in logs:
            k = record["member"]
            if download:
                fetch_archive(record, folder)
            file = folder / f"trace-{k}.zip"
            row = read_source(file, record, operations=series == "validation")
            require(encode(row).encode() == stream.readline(), "Different source evidence")
            print("REPROD", k, "совпадает", flush=True)
            del row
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


def earliest(*values):
    return min((v for v in values if v is not None), default=None)


def compare_volume(row, item, cutoffs):
    # Timelines start independently for every recorded instance. Compare times
    # only within an instance, and take the union of decisions at the log level.
    instances = row["instances"]
    item["timing"] = []
    for i, instance in enumerate(instances):
        clocks = {}
        for direction, limit in cutoffs.items():
            first = next((tick for tick, x in instance[direction] if rule_volume(x) >= limit), None)
            clocks[direction + "_rule"] = None if first is None else first / FREQUENCY
        fwd = item["context_times"][i]
        rev = item["original_times"][i]

        clocks.update(
            window_s=earliest(fwd["first_window_s"], rev["first_window_s"]),
            forest_s=earliest(fwd["first_alert_s"], rev["first_alert_s"]),
            rule_s=earliest(clocks["forward_rule"], clocks["reverse_rule"]),
            events=instance["events"],
        )
        if "renames" in instance:
            writes, renames = instance["writes"], instance["renames"]
            require(
                type(writes) is type(renames) is int
                and min(writes, renames) >= 0
                and writes + renames <= instance["events"]
                and len(instance["forward"]) <= renames
                and len(instance["reverse"]) <= writes,
                "Impossible file operation counts",
            )
            shared = instance["shared_paths"]
            require(
                type(shared) is int and 0 <= shared <= min(writes, 2 * renames),
                "Impossible shared path count",
            )
            clocks.update(writes=writes, renames=renames, shared_paths=shared)
        item["timing"].append(clocks)
    for direction in cutoffs:
        key = direction + "_rule"
        item[key] = any(t[key] is not None for t in item["timing"]) if instances else None
    item["rule_combined"] = item["forward_rule"] or item["reverse_rule"]


def timeline_csv(series):
    """One row per instance. Blanks denote absent clocks, never zero seconds."""
    stream = io.StringIO()
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(
        [
            "series",
            "member",
            "instance",
            "instance_events",
            "writes",
            "renames",
            "shared_paths",
            "first_window_s",
            "first_forest_s",
            "first_rule_s",
            "status",
        ]
    )
    for name in series:
        for record in load(DATA / f"reprod_{name}_results.json")["records"]:
            if not record["instances"]:
                writer.writerow(
                    [name, record["member"], None, None, None, None, None, None, None, None, "unattributed"]
                )
            for index, clocks in enumerate(record["timing"], 1):
                times = [clocks[k] for k in ("window_s", "forest_s", "rule_s")]
                writer.writerow(
                    [
                        name,
                        record["member"],
                        index,
                        clocks["events"],
                        clocks.get("writes"),
                        clocks.get("renames"),
                        clocks.get("shared_paths"),
                        *times,
                        "no_window" if times[0] is None else "scored",
                    ]
                )
    return stream.getvalue().encode("ascii")


def check_series(*, write=False):
    for series in ("holdout", "validation"):
        check(write=write, series=series)
    data = timeline_csv(("holdout", "validation"))
    if write:
        TABLE.write_bytes(data)
    require(TABLE.read_bytes() == data, "Outdated timing table")


def summarize(records):
    valid = [r for r in records if r["instances"]]
    methods = (
        "context",
        "original",
        "expanded",
        "original_combined",
        "expanded_combined",
        "forward_rule",
        "reverse_rule",
        "rule_combined",
    )
    unscored = [r["member"] for r in valid if not (r["forward_windows"] or r["reverse_windows"])]
    return dict(
        known=len(valid),
        unknown=[r["member"] for r in records if not r["instances"]],
        no_windows=unscored,
        both_orders=[r["member"] for r in valid if r["context"] and r["original"]],
        only_forest=[r["member"] for r in valid if r["original_combined"] and not r["rule_combined"]],
        only_rule=[r["member"] for r in valid if r["rule_combined"] and not r["original_combined"]],
        expanded_changes=[r["member"] for r in valid if r["original_combined"] != r["expanded_combined"]],
        totals={k: sum(r[k] for r in valid) for k in methods},
    )


def check(write=False, *, series="holdout"):
    logs = manifest(series)
    _, model = expanded()
    original, lock = frozen()
    models = dict(context=load(CONTEXT), original=original, expanded=model)
    cutoffs = dict(forward=load(FORWARD_LOCK)["thresholds"]["volume"], reverse=lock["thresholds"]["volume"])
    path = DATA / f"reprod_{series}.jsonl.gz"
    output = DATA / f"reprod_{series}_results.json"
    records = []
    with gzip.open(path, "rb") as f:
        for entry in logs:
            row = json.loads(f.readline())
            require(
                row["member"] == entry["member"] and set(row) == {"member", "instances"}, "Changed log order"
            )
            for r in row["instances"]:
                fields = {"events", "forward", "reverse"}
                if series == "validation":
                    fields.update(("writes", "renames", "shared_paths"))
                require(set(r) == fields, "Missing or unexpected process measurements")
                require(
                    type(r["events"]) is int and r["events"] >= len(r["forward"]) + len(r["reverse"]),
                    "Invalid event count",
                )
            item = assess(row, models)
            compare_volume(row, item, cutoffs)
            records.append(item)
        require(not f.read(1), "Extra holdout logs")
    result = dict(
        vectors=digest(path),
        logs=digest(DATA / f"reprod_{series}_logs.json"),
        cutoffs=cutoffs,
        records=records,
        **summarize(records),
    )
    if write:
        output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    require(result == load(output), "Different holdout decisions")
    print(
        f"REPROD {series}. Журналов {len(records)}, с известным процессом {result['known']}, без оценки {len(result['no_windows'])}. "
        f"Сигнал леса в {result['totals']['original_combined']}, правила в {result['totals']['rule_combined']}."
    )
    return result
