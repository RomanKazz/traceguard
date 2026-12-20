"""Pilot study and shared offline scoring for fixed REPROD Process Monitor logs."""

import argparse
import csv
import hashlib
import json
import math
import re
from collections import Counter
from itertools import zip_longest

from .collection_v2 import digest
from .context.evidence import evaluate, inspect_model, original, encode
from .context.features import DATA, MODEL, PLAN_DATA
from .context.learn import rule_volume
from .early.public import score
from .native_suite import load
from .study.models import require

PLAN = DATA / "reprod.json"
MANIFEST = DATA / "reprod_logs.json"
CATALOG = DATA / "reprod_catalog.csv"
VECTORS = DATA / "reprod_vectors.jsonl"
RESULTS = DATA / "reprod_results.json"


def check_selection(plan, manifest):
    """Recompute the original selection, including size ties, without model inputs."""
    require(digest(CATALOG) == manifest["catalog_sha256"], "Recording metadata changed")
    with CATALOG.open(encoding="utf-8", newline="") as stream:
        rows = [{k: int(v) if v else None for k, v in r.items()} for r in csv.DictReader(stream)]
    require(
        [r["member"] for r in rows] == list(range(1, manifest["available"] + 1))
        and all(r["anomalous"] in (0, 1) and r["failed"] in (0, 1) and r["bytes"] > 0 for r in rows),
        "Incomplete recording catalog",
    )
    eligible = [
        r
        for r in rows
        if r["anomalous"] and not r["failed"] and (r["file_ops"] or 0) > 0 and (r["new_files"] or 0) > 0
    ]
    eligible.sort(key=lambda r: (r["bytes"], r["member"]))
    chosen = eligible[:4] + [r for r in eligible if r["new_files"] >= 20][:2]
    require(
        len(eligible) == manifest["eligible"]
        and [r["member"] for r in chosen] == plan["members"]
        and len(chosen) == len(manifest["logs"]) == len(set(plan["members"])) == 6
        and all(
            all(a[k] == b[k] for k in ("member", "volume", "bytes", "file_ops", "new_files"))
            for a, b in zip(chosen, manifest["logs"])
        ),
        "Recording selection differs from the frozen protocol",
    )
    return eligible


def evaluate_instance(row, model, volume):
    counts = row["operations"]
    require(
        set(row) == {"observed", "operations", "missing", "windows", "all_users"}
        and len(counts) == 5
        and all(type(n) is int and n >= 0 for n in counts)
        and type(row["observed"]) is int
        and type(row["all_users"]) is int
        and 0 <= row["all_users"] <= counts[3]
        and row["observed"] >= sum(counts),
        "Unexpected operation counts",
    )
    require(
        all(
            type(k) is int and re.fullmatch(r"[a-zA-Z]+", error) and type(n) is int and n > 0
            for k, error, n in row["missing"]
        ),
        "Invalid coverage information",
    )
    valid = not row["missing"]
    require(valid or not row["windows"], "No partial instances may contribute predictions")
    decisions = Counter()
    sequence = bytearray()
    last = -1
    for i, x, v in row["windows"]:
        require(
            type(i) is int
            and last < i < sum(counts)
            and len(x) == 17
            and len(v) == 10
            and all(type(n) in (float, int) and math.isfinite(n) and n >= 0 for n in x + v)
            and 2 <= x[16] <= x[3] <= x[0] <= 512
            and 0 <= x[13] <= 1000
            and all(z <= (2 if j == 8 else 1) for j, z in enumerate(v)),
            "Malformed public inputs",
        )
        last = i
        previous = score(original(), x) >= 0.5
        forest = evaluate(model["trees"], v) >= model["threshold"]
        sequence.append(int(previous) + 2 * int(forest))
        decisions["previous"] += previous
        decisions["forest"] += forest
        decisions["volume"] += rule_volume(v) >= volume
    require(len(row["windows"]) <= counts[3], "More decisions than renames")
    return dict(
        observed=row["observed"],
        all_users=row["all_users"],
        operations=counts,
        status="incomplete" if not valid else "scored" if row["windows"] else "no_gate",
        missing=row["missing"],
        windows=len(row["windows"]),
        decision_sha256=hashlib.sha256(sequence).hexdigest() if valid else None,
        positives={key: decisions[key] if valid else None for key in ("previous", "forest", "volume")},
    )


def analyze(lines, plan, manifest):
    model = load(MODEL)
    inspect_model(model)
    freeze = load(DATA / "context_freeze.json")
    require(
        plan["model_sha256"] == digest(MODEL) == freeze["model_sha256"]
        and plan["original_model_sha256"] == PLAN_DATA["original_model_sha256"],
        "Frozen models changed",
    )
    require(
        [a["member"] for a in manifest["logs"]] == plan["members"]
        and len(set(plan["members"])) == len(plan["members"]) > 0,
        "Different set or order of log records",
    )
    records = []
    for evidence, meta in zip_longest(lines, manifest["logs"]):
        require(
            evidence is not None
            and meta is not None
            and set(evidence) == {"member", "sha256", "instances"}
            and type(evidence["member"]) is int
            and evidence["member"] == meta["member"]
            and isinstance(evidence["instances"], list)
            and evidence["sha256"] == meta["sha256"]
            and re.fullmatch(r"[a-f0-9]{64}", meta["sha256"]),
            "Log digest mismatch",
        )
        instances = [
            evaluate_instance(p, model, freeze["thresholds"]["volume"]) for p in evidence["instances"]
        ]
        complete = bool(instances) and all(row["status"] != "incomplete" for row in instances)
        alerts = {
            key: any(row["positives"][key] for row in instances) if complete else None
            for key in ("previous", "forest", "volume")
        }
        records.append(dict(member=meta["member"], instances=instances, alerts=alerts))
    instances = [p for record in records for p in record["instances"]]
    return dict(
        logs=len(records),
        attributed_logs=sum(bool(r["instances"]) for r in records),
        instances=len(instances),
        complete_instances=sum(p["status"] != "incomplete" for p in instances),
        scored_instances=sum(p["status"] == "scored" for p in instances),
        windows=sum(p["windows"] for p in instances),
        complete_logs=sum(r["alerts"]["forest"] is not None for r in records),
        alerts={k: sum(r["alerts"][k] is True for r in records) for k in ("previous", "forest", "volume")},
        records=records,
    )


def check(publish=False):
    plan, manifest = load(PLAN), load(MANIFEST)
    check_selection(plan, manifest)
    lines = [json.loads(line) for line in VECTORS.read_text(encoding="utf-8").splitlines()]
    result = dict(
        plan_sha256=digest(PLAN),
        manifest_sha256=digest(MANIFEST),
        vectors_sha256=digest(VECTORS),
        **analyze(lines, plan, manifest),
    )
    if publish:
        RESULTS.write_bytes((json.dumps(result, allow_nan=False, indent=2) + "\n").encode())
    else:
        require(load(RESULTS) == result, "Recomputed REPROD results differ")
    print(
        f"REPROD. Журналов {result['logs']}, полных проверок {result['complete_logs']}, "
        f"оценок {result['windows']}. Сигналы по журналам",
        result["alerts"],
    )
    return result


def reproduce(publish=False):
    """Import the optional PML reader only for a full replay with the local archives."""
    from .reprod_input import FOLDER, archive_digest, read_recording

    manifest = load(MANIFEST)
    check_selection(load(PLAN), manifest)
    bodies = []
    for entry in manifest["logs"]:
        index = entry["member"]
        print("Проверяю журнал", index, flush=True)
        path = FOLDER / f"trace-{index}.zip"
        require(
            path.stat().st_size == entry["bytes"] and archive_digest(path) == entry["sha256"],
            "Wrong PML archive",
        )
        records = read_recording(path)
        bodies.append(encode(dict(member=index, sha256=entry["sha256"], instances=records)))
    payload = "".join(bodies).encode("utf-8")
    if publish:
        VECTORS.write_bytes(payload)
    else:
        require(VECTORS.read_bytes() == payload, "Reconstructed input vectors differ")
    return check(publish=publish)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "source", "fetch", "report"))
    args = parser.parse_args()
    if args.command == "check":
        check()
    elif args.command == "fetch":
        from .reprod_input import fetch_logs

        manifest = load(MANIFEST)
        check_selection(load(PLAN), manifest)
        fetch_logs(manifest)
    else:
        reproduce(publish=args.command == "report")


if __name__ == "__main__":
    main()
