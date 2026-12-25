"""Bounded Windows study. The release plan is immutable once a capture starts."""

import subprocess
import sys

from .portable import PROJECT, DATA, verify
from ..collection_v2 import digest
from ..live_ai import atomic_json, run
from ..live_ai_report import evaluate
from ..quality_report import check_independent
from ..study.models import require
from ..supervised import settings, rehash

OUTPUT = DATA / "early-v1"
# Keep the immutable acquisition protocol beside its raw logs.
PLAN = OUTPUT / "capture-plan.json"


def collect(out=OUTPUT, single=False):
    require(
        PLAN.is_file(), "Missing private capture protocol. For published data run python -m traceguard check."
    )
    if not out.exists():
        out.mkdir()
        atomic_json(out / "captures.json", dict(plan_sha256=digest(PLAN), attempts=[]))
    plan, state, done = settings(out, PLAN)
    require(verify() == plan["forest_sha256"], "Different local weights")
    if not single:
        for index in range(len(done), len(plan["order"])):
            print("Starting slot", index + 1, plan["order"][index], flush=True)
            subprocess.run(
                [sys.executable, "-m", "traceguard.early", "one", "--output", str(out.resolve())],
                cwd=PROJECT,
                check=True,
            )
        return
    i = len(done)
    require(i < len(plan["order"]), "Trial plan complete")
    model = DATA / "isolation-forest-v2-pilot"
    order = plan["order"][i]
    folder, summary = run(
        PROJECT,
        model,
        early_complete=True,
        trial_order=order,
        baseline_after=plan["baseline_after"][i],
        comparison=DATA / plan["training"],
        local=True,
        flush_ms=plan["flush_ms"],
    )
    attempt = dict(group=folder.name, order=order, error=summary["failure"])
    state["attempts"].append(attempt)
    try:
        require(not attempt["error"], attempt["error"])
        check_independent(folder)
        rehash(folder)
        rehash(folder, fast=True)
        r = evaluate(folder, model, save=False)
        require(r["validation_passed"] and r["all_reference_windows_scored"], str(r["errors"]))
        for file in ("early-decisions.jsonl", "early-publication.json", "early-notifications.json"):
            require((folder / file).is_file(), "No local evidence file " + file)
        print("Recorded slot", i + 1, folder.name, flush=True)
    except Exception as exc:
        attempt["error"] = str(exc) or type(exc).__name__
        raise
    finally:
        atomic_json(out / "captures.json", state)
