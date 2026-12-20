"""Prospective paired check. A previously held-out study is now candidate development data."""

from .study import (
    RULES,
    TRAIN,
    SPEC,
    MODEL,
    TEST,
    FOLLOW,
    FREEZE,
    PLAN,
    NAMES,
    followup,
    train,
    corpus,
    frozen,
)
from .window import DATA, MATCH_PLAN, MATCH, MIXED, MIX_LOCK, RESULTS, STRESS
from ..collection_v2 import digest
from ..context.evidence import encode, inspect_trees
from ..native_suite import load
from ..study.models import require

SUMMARY = DATA / "activity_matched_results.json"
CSV = DATA / "activity_matched.csv"


def design():
    plan = load(MATCH_PLAN)
    tasks = plan["matched"]
    previous = SPEC["train"] + SPEC["test"] + followup()["stress"]
    require(
        plan["inputs"]
        == {p.name: digest(p) for p in (PLAN, TRAIN, TEST, MODEL, FREEZE, STRESS, FOLLOW, RESULTS)}
        and plan["sessions"] == SPEC["sessions"] == 8
        and len(set(tasks)) == len(tasks) == 8
        and not set(tasks) & set(previous)
        and sorted(tasks) == sorted(job for group in plan["fractions"].values() for job in group),
        "Inputs or matched task design changed",
    )
    return plan


def fit():
    design()
    old, _ = frozen()
    # Do not train on the first held-out series or the final matched cases.
    development = corpus("train")
    extra = corpus("stress", old)
    shift = len(SPEC["train"])
    cases = development + [dict(c, group=c["group"] + shift) for c in extra]
    model, lock = train(cases, mixed=True)
    lock.update(matched_plan_sha256=digest(MATCH_PLAN), stress_sha256=digest(STRESS))
    return model, lock, cases


def candidate():
    design()
    model, lock = load(MIXED), load(MIX_LOCK)
    require(
        lock["matched_plan_sha256"] == digest(MATCH_PLAN)
        and lock["train_sha256"] == digest(TRAIN)
        and lock["stress_sha256"] == digest(STRESS)
        and lock["model_sha256"] == digest(MIXED)
        and lock["folds"] == 16
        and lock["processes"] == 256
        and model["names"] == NAMES
        and model["version"] == 3
        and model["threshold"] == lock["thresholds"]["forest"]
        and set(lock["thresholds"]) == {"forest", *RULES}
        and all(0 < t < 1 for t in lock["thresholds"].values()),
        "Changed mixed forest or inputs",
    )
    inspect_trees(model["trees"], 100, 5, len(NAMES))
    return model, lock


def freeze():
    from .capture import published, read

    require(
        not any(p.exists() for p in (MATCH, MIXED, MIX_LOCK))
        and not any(a["phase"] == "matched" for a in read()["attempts"]),
        "Matched series already started",
    )
    require(
        TRAIN.read_bytes() == published("train") and STRESS.read_bytes() == published("stress"),
        "Local development receipts differ",
    )
    model, lock, _ = fit()
    with MIXED.open("xb") as f:
        f.write(encode(model).encode())
    lock["model_sha256"] = digest(MIXED)
    with MIX_LOCK.open("xb") as f:
        f.write(encode(lock).encode())
    candidate()
    print("Смешанное обучение", lock["thresholds"], lock["oof"])
