"""Paired evidence, process-level fitting and calibration on development task groups only."""

from collections import Counter
import json
import re
from .window import (
    PLAN,
    SPEC,
    MODEL,
    FREEZE,
    TRAIN,
    TEST,
    FOLLOW,
    PATHS,
    NAMES,
    CHILD,
    SET,
    REMOVE,
    WRITE,
    RENAME,
    replay,
)
from ..collection_v2 import digest
from ..context.evidence import encode, evaluate, inspect_trees
from ..context.features import MODEL as TRANSFER, FREEZE as PRIOR, replay as forward
from ..context.learn import calibrate, fit, rule_volume
from ..native_suite import load
from ..study.models import require

LEARNED = ("tree2", "forest10", "forest17", "forest")
RULES = ("volume", "peak")
HEX = re.compile(r"[a-f0-9]{64}")


def followup():
    extra = load(FOLLOW)
    tasks = extra["stress"]
    require(
        all(
            extra[k + "_sha256"] == digest(p)
            for k, p in (("plan", PLAN), ("test", TEST), ("model", MODEL), ("freeze", FREEZE))
        )
        and extra["sessions"] == SPEC["sessions"]
        and len(tasks) == len(set(tasks)) == 8
        and not set(tasks) & set(SPEC["train"] + SPEC["test"])
        and sorted(tasks) == sorted(job for group in extra["fractions"].values() for job in group),
        "Changed follow-up inputs or overlapping tasks",
    )
    return extra


def samples(session, phase, slot, model):
    require(
        set(session) == {"attempts", "slot", "frequency", "lost", "watcher_errors", "build", "cases"}
        and session["slot"] == slot
        and session["lost"] == 0
        and type(session["slot"]) is type(session["lost"]) is int
        and 1 <= slot <= SPEC["sessions"]
        and type(session["attempts"]) is int
        and session["attempts"] > 0
        and type(session["watcher_errors"]) is int
        and session["watcher_errors"] >= 0
        and len(session["build"]) == 3
        and all(HEX.fullmatch(v) for v in session["build"]),
        "Unexpected activity metadata",
    )
    frequency = session["frequency"]
    stress, matched = phase == "stress", phase == "matched"
    plan = SPEC
    secondary = None
    holdout = phase == "holdout"
    if holdout:
        from .holdout import expanded

        plan, active = expanded()
        secondary = active["trees"], active["threshold"]
    if stress:
        plan = followup()
        lock = load(FREEZE)
        secondary = lock["other"]["tree2"], lock["thresholds"]["tree2"]
    if matched:
        from .matched import candidate, design

        plan = design()
        mixed, _ = candidate()
        secondary = mixed["trees"], mixed["threshold"]
    jobs = plan[phase]
    raw = session["cases"]
    require(
        set(raw) == {j + s for j in jobs for s in ("_ok", "_short")}
        and (model is None) == (phase == "train"),
        "Incorrect activity tasks or model phase",
    )
    result = []
    for group, task in enumerate(jobs):
        count = SPEC["counts"][(slot - 1 + group) % 4]
        delay = SPEC["gap_ms"][(slot - 1 + 3 * group) % 4]
        seed_slot = 1 + (slot - 1) % 4 if matched else slot
        seed = plan["seed"] + 100 * seed_slot + group + 10000 * (phase == "test")
        proofs = []
        for y, suffix in enumerate(("_ok", "_short")):
            job = task + suffix
            sample = raw[job]
            r = sample["proof"]
            fields = {"source", "count", "delay", "seed", "rows", "retained", "exported", "helper", "marker"}
            if matched:
                fields.update(("variable", "logical"))
                require(
                    r["variable"] is (((slot - 1) // 4 + slot + group) % 2 == 1)
                    and HEX.fullmatch(r["logical"]),
                    "Incorrect matched variant",
                )
            require(
                set(sample) == {"first", "last", "events", "proof", "scores"}
                and set(r) == fields
                and HEX.fullmatch(r["source"])
                and (r["count"], r["seed"], r["delay"]) == (count, seed, delay)
                and r["helper"] is ((slot + group) % 2 == 0)
                and r["marker"] is ((slot + group) % 4 < 2)
                and all(type(r[k]) is int for k in ("rows", "retained", "exported", "count", "seed", "delay"))
                and 20 * count <= r["rows"] <= 58 * count,
                "Invalid activity fixture receipt",
            )
            proofs.append((r["source"], r["rows"], r.get("logical")))
            records, keys, saved = r["rows"], r["retained"], r["exported"]
            if y == 0:
                valid = records == saved == keys
            elif task == "same_size" or (
                (matched or holdout) and task in plan["fractions"]["duplicate_instead_of_one"]
            ):
                valid = records == saved and keys == records - count
            elif (stress or matched or holdout) and task in plan["fractions"]["one_missing_per_document"]:
                valid = keys == saved == records - count
            else:
                half = (
                    plan["fractions"]["half"]
                    if stress or matched or holdout
                    else ("quote", "columns", "sorted", "tabs")
                )
                factor = 2 if task in half else 4
                valid = keys == saved and records - (factor - 1) * count <= keys * factor <= records
            require(valid, "Independent row verification failed")
            events = sample["events"]
            start, end = sample["first"], sample["last"]
            require(
                0 < len(events) <= 16384
                and events[0][0] == 0
                and type(start) is int
                and type(end) is int
                and start >= 0
                and end > 0
                and events[-1][0] >= start,
                "Invalid activity trace",
            )
            decisions = list(replay(events, frequency))
            counts = Counter(e[1] for e in events)
            targets = {e[3] for e in events if e[1] == RENAME}
            require(
                counts[RENAME] == count == len(targets) == len({e[2] for e in events if e[1] == RENAME})
                and targets == {e[2] for e in events if e[1] == WRITE and e[4] > 0}
                and all(start <= e[0] <= start + end for e in events if e[1] in (WRITE, RENAME))
                and len(decisions) == len(sample["scores"]),
                "Incomplete file activity or decisions",
            )
            observed = [counts[CHILD], counts[SET], counts[REMOVE]]
            # Missing ancillary events count as a measurement, not an exclusion.
            windows = []
            previous = 0
            for (index, v), (i, value, alert, when, *other) in zip(decisions, sample["scores"]):
                require(
                    type(i) is int
                    and i == index
                    and type(when) is int
                    and previous <= when
                    and 0 <= events[i][0] - start <= when < 2**53,
                    "Inconsistent activity timing",
                )
                previous = when
                if secondary is not None:
                    require(
                        len(other) == 2
                        and type(other[0]) in (float, int)
                        and abs(evaluate(secondary[0], v) - other[0]) < 1e-12
                        and other[1] is (other[0] >= secondary[1]),
                        "Secondary score changed",
                    )
                else:
                    require(not other, "Unplanned score")
                if model is not None:
                    require(
                        type(value) in (float, int)
                        and abs(evaluate(model["trees"], v) - value) < 1e-12
                        and alert is (value >= model["threshold"]),
                        "Windows and Python scores differ",
                    )
                else:
                    require(value is None and alert is None, "Training must not use a fitted activity model")
                windows.append(dict(x=v, alert=alert, when=when, second=other[1] if other else None))
            legacy = [v for _, _, v in forward([e for e in events if e[1] < CHILD], frequency)]
            result.append(
                dict(
                    group=group,
                    stress=stress,
                    variable=r.get("variable"),
                    logical=r.get("logical"),
                    source=r["source"],
                    session=slot,
                    job=job,
                    y=y,
                    windows=windows,
                    legacy=legacy,
                    end=end,
                    frequency=frequency,
                    observed=observed,
                    requested=[r["helper"], r["marker"], r["marker"]],
                )
            )
        require(proofs[0] == proofs[1], "Different source records in a pair")
    return result


def corpus(phase, model=None):
    rows = [json.loads(line) for line in PATHS[phase].read_bytes().splitlines()]
    require(
        len(rows) == SPEC["sessions"] and all(r["build"] == rows[0]["build"] for r in rows),
        "Incomplete series or changed build",
    )
    return [c for slot, s in enumerate(rows, 1) for c in samples(s, phase, slot, model)]


def frozen():
    model, lock = load(MODEL), load(FREEZE)
    require(
        lock["plan_sha256"] == digest(PLAN)
        and lock["model_sha256"] == digest(MODEL)
        and lock["train_sha256"] == digest(TRAIN)
        and lock["transfer_sha256"] == digest(TRANSFER)
        and lock["prior_sha256"] == digest(PRIOR)
        and model["version"] == 3
        and model["names"] == NAMES
        and model["threshold"] == lock["thresholds"]["forest"]
        and set(lock["thresholds"]) == set(LEARNED + RULES)
        and set(lock["other"]) == set(LEARNED) - {"forest"}
        and all(0 < t < 1 for t in lock["thresholds"].values()),
        "Invalid activity model or training evidence",
    )
    inspect_trees(model["trees"], 100, 5, len(NAMES))
    for k, width in (("tree2", len(NAMES)), ("forest10", 10), ("forest17", 17)):
        inspect_trees(lock["other"][k], 1 if k == "tree2" else 100, 2 if k == "tree2" else 5, width)
    return model, lock


def scores(v, models):
    # Compare against an interpretable rule with the same chance to use repeated reads.
    peak = 0.0 if v[2] >= 0.5 else 1.0 if v[3] < 0.5 else v[14]
    return dict(
        volume=rule_volume(v), peak=peak, **{key: evaluate(trees, v) for key, trees in models.items()}
    )


def train(cases, *, mixed=False, expanded=False):
    learned = ("forest",) if mixed else LEARNED

    def models(rows):
        trees = fit(rows, prefixes=() if mixed else (10, 17))
        return {key: trees[key] for key in learned}

    groups = sorted({c["group"] for c in cases})
    expected = 32 if expanded else len(SPEC["train"]) + (len(followup()["stress"]) if mixed else 0)
    require(
        groups == list(range(expected)) and not set(SPEC["train"]) & set(SPEC["test"]),
        "Unexpected training groups or overlapping test",
    )
    oof = {k: [] for k in learned + RULES}
    for group in groups:
        left = [c for c in cases if c["group"] != group]
        right = [c for c in cases if c["group"] == group]
        require(not {c["job"] for c in left} & {c["job"] for c in right}, "Task leakage")
        trees = models(left)
        for c in right:
            decisions = [scores(w["x"], trees) for w in c["windows"]]
            for k, rows in oof.items():
                rows.append((c["y"], max((s[k] for s in decisions), default=0.0)))
    limits = {k: calibrate(rows, fp_cost=1.5 if expanded else 1) for k, rows in oof.items()}
    predictions = {
        k: dict(
            tp=sum(y == 1 and p >= limits[k] for y, p in rows),
            fp=sum(y == 0 and p >= limits[k] for y, p in rows),
        )
        for k, rows in oof.items()
    }
    trees = models(cases)
    model = dict(version=3, names=NAMES, threshold=limits["forest"], trees=trees.pop("forest"))
    lock = dict(
        plan_sha256=digest(PLAN),
        train_sha256=digest(TRAIN),
        transfer_sha256=digest(TRANSFER),
        prior_sha256=digest(PRIOR),
        folds=len(groups),
        processes=len(cases),
        oof=predictions,
        thresholds=limits,
        other=trees,
    )
    return model, lock


def freeze():
    from .capture import read, published

    require(
        not (TEST.exists() or MODEL.exists() or FREEZE.exists())
        and not any(a["phase"] == "test" for a in read()["attempts"]),
        "Study already frozen or testing began",
    )
    require(TRAIN.read_bytes() == published("train"), "Local training receipts differ")
    model, lock = train(corpus("train"))
    with MODEL.open("xb") as f:
        f.write(encode(model).encode())
    lock["model_sha256"] = digest(MODEL)
    with FREEZE.open("xb") as f:
        f.write(encode(lock).encode())
    frozen()
    print("Только обучение", lock["thresholds"], lock["oof"])


def refit(model, lock, train_cases, test_cases, strict=False):
    new, meta = train(train_cases)
    require(all(v == lock[k] for k, v in meta.items() if k != "other"), "Changed activity calibration")
    exact = new == model and meta["other"] == lock["other"]
    require(not strict or exact, "Activity parameters differ")
    if not exact:
        original = dict(forest=model["trees"], **lock["other"])
        repeated = dict(forest=new["trees"], **meta["other"])
        for c in train_cases + test_cases:
            for w in c["windows"]:
                a, b = scores(w["x"], original), scores(w["x"], repeated)
                require(
                    all((a[k] >= t) == (b[k] >= t) for k, t in lock["thresholds"].items()),
                    "Refit changed a decision",
                )
    print("Повторное обучение на событиях после переименования. Совпадение параметров", exact)
