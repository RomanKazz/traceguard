"""Fit one experimental forest after the benign challenge. Never use follow-up logs in fitting."""

import json

from . import benign
from .features import ROOT, DATA, DEV, NAMES, replay
from .evidence import corpus, encode, inspect_model, inspect_trees, evaluate
from .learn import development
from ..collection_v2 import digest
from ..native_suite import load
from ..study.models import require

PLAN = DATA / "export_generalization.json"
PROTOCOL = load(PLAN)
MODEL = DATA / "export_forest.json"
FREEZE = DATA / "export_freeze.json"
EVENTS = DATA / "export_events.jsonl"
RESULTS = DATA / "export_results.json"
LOCAL = ROOT / "recordings" / PROTOCOL["id"]
GROUPS = {"csv_atomic": 8, "csv_staging": 8, "json_compact": 9, "utf8_export": 10}


def verify_inputs():
    hashes = PROTOCOL["frozen_sha256"]
    require(
        set(hashes)
        == {
            "context.json",
            DEV.name,
            "context_freeze.json",
            benign.PLAN.name,
            benign.EVENTS.name,
            "reprod_extension.json",
        }
        and all(digest(DATA / name) == expected for name, expected in hashes.items())
        and set(GROUPS) == set(benign.PROTOCOL["conversions"]),
        "Development evidence changed",
    )
    benign.frozen()


def training():
    verify_inputs()
    cases = corpus(DEV, "train")
    require(len(cases) == 128, "Unexpected original training size")
    model, cutoffs = benign.frozen()
    for slot, raw in enumerate(benign.EVENTS.read_bytes().splitlines(), 1):
        session = json.loads(raw)
        for row in benign.evaluate_session(session, slot, model, cutoffs):
            job = row["job"]
            if job not in GROUPS:
                require(row["windows"] == 0, "A native workload produced training inputs")
                continue
            events = session["cases"][job]["events"]
            windows = [dict(x=v) for _, _, v in replay(events, session["frequency"])]
            require(windows and len(windows) == row["windows"], "Missing conversion input")
            cases.append(dict(session=slot, group=GROUPS[job], job=job, y=0, windows=windows))
    require(len(cases) == 160, "Incomplete development evidence")
    return cases


def fit(cases):
    models, thresholds, oof = development(cases, expected_groups=11)
    model = dict(version=2, names=NAMES, threshold=thresholds["forest"], trees=models["forest"])
    retain = ("forest", "tree2", "volume")
    summary = dict(
        plan_sha256=digest(PLAN),
        folds=11,
        processes=len(cases),
        positive=sum(c["y"] for c in cases),
        decisions=sum(len(c["windows"]) for c in cases),
        thresholds={k: thresholds[k] for k in retain},
        oof={k: oof[k] for k in retain},
        tree2=models["tree2"],
    )
    return model, summary


def freeze():
    require(
        not any(
            p.exists()
            for p in (
                MODEL,
                FREEZE,
                EVENTS,
                RESULTS,
                LOCAL / "attempts.json",
                DATA / "reprod_extension_results.json",
            )
        ),
        "Frozen model or study already exists",
    )
    model, summary = fit(training())
    inspect_model(model)
    MODEL.write_bytes(encode(model).encode())
    summary["model_sha256"] = digest(MODEL)
    FREEZE.write_bytes(encode(summary).encode())
    print({k: v for k, v in summary.items() if k != "tree2"})


def frozen():
    verify_inputs()
    model, summary = load(MODEL), load(FREEZE)
    inspect_model(model)
    inspect_trees(summary["tree2"], 1, 2, len(NAMES))
    require(
        summary["plan_sha256"] == digest(PLAN)
        and summary["model_sha256"] == digest(MODEL)
        and model["threshold"] == summary["thresholds"]["forest"]
        and summary["folds"] == 11
        and summary["processes"] == 160,
        "Changed candidate parameters",
    )
    return model, summary


def refit(extra=(), *, exact=False):
    """Report changed decisions separately from differences in floating-point parameters."""
    original, record = frozen()
    cases = training()
    model, summary = fit(cases)
    same = model == original and summary["tree2"] == record["tree2"]
    require(
        all(summary[k] == record[k] for k in summary if k != "tree2") and (not exact or same),
        "Changed refit results",
    )
    windows = [w["x"] for c in cases for w in c["windows"]] + list(extra)
    for name, before, after in (
        ("forest", original["trees"], model["trees"]),
        ("tree2", record["tree2"], summary["tree2"]),
    ):
        t = summary["thresholds"][name]
        require(
            all((evaluate(before, x) >= t) == (evaluate(after, x) >= t) for x in windows),
            "Different refitted decisions in " + name,
        )
    return dict(same_parameters=same, windows=len(windows), changed_decisions=0)
