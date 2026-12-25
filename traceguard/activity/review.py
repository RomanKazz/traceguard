"""Reconcile completed, pre-registered lab exports. Never silence the live detector."""

import gzip
import json
import re
from .capture import trial
from .study import samples, frozen
from .window import ROOT, DATA
from ..context.evidence import encode
from ..native_suite import load
from ..study.models import require

LOCAL = ROOT / "recordings/review-v1"
LOG = DATA / "export_review.jsonl.gz"
RESULT = DATA / "export_review_results.json"


def confirmed(reference, actual, exact):
    """Fail closed on missing, incomplete, extra or malformed file proofs."""
    return (
        exact is True
        and isinstance(reference, list)
        and isinstance(actual, list)
        and 0 < len(reference) <= 32
        and all(isinstance(h, str) and re.fullmatch("[a-f0-9]{64}", h) for h in reference)
        and actual == reference
    )


def receipts():
    for slot in range(1, 9):
        token = (LOCAL / f"{slot}.txt").read_text().strip()
        require(re.fullmatch("[a-f0-9]{32}", token), "Missing review run")
        folder = LOCAL / token
        session = trial(folder, "holdout", slot)
        review = load(folder / "review.json")
        cases = load(folder / "cases.json")["cases"]
        require(
            review["registered"] < min(c["begin"] for c in cases)
            and max(c["last"] for c in cases) < review["verified"],
            "Invalid registration timing",
        )
        yield encode(dict(session=dict(attempts=1, **session), reviews=review["reviews"])).encode()


def check(write=False, local=False):
    if write:
        LOG.write_bytes(gzip.compress(b"".join(receipts()), mtime=0))
    with gzip.open(LOG, "rb") as f:
        lines = f.readlines()
    require(len(lines) == 8 and (not local or lines == list(receipts())), "Review evidence differs")
    rows = []
    for slot, line in enumerate(lines, 1):
        block = json.loads(line)
        cases = samples(block["session"], "holdout", slot, frozen()[0])
        proofs = {p["task"]: p for p in block["reviews"]}
        require(len(proofs) == len(cases) == len(block["reviews"]), "Missing review")
        for c in cases:
            name = c["job"]
            p = proofs[name]
            pair = name.rsplit("_", 1)[0]
            count = block["session"]["cases"][name]["proof"]["count"]
            require(
                len(p["expected"]) == count and p["expected"] == proofs[pair + "_ok"]["expected"],
                "A registered reference must be the same for both outcomes",
            )
            ok = confirmed(p["expected"], p["actual"], p["exact"])
            require(ok is p["confirmed"], "PowerShell and Python disagree on registered export")
            alert = any(w["alert"] for w in c["windows"])
            rows.append(
                dict(
                    slot=slot,
                    task=name,
                    loss=c["y"],
                    alert=alert,
                    confirmed=ok,
                    unresolved_alert=alert and not ok,
                    needs_review=not ok,
                )
            )
    counts = {
        label: [sum(r[label] for r in rows if r["loss"] == y) for y in (1, 0)]
        for label in ("alert", "unresolved_alert", "needs_review")
    }
    result = dict(processes=len(rows), tp_fp=counts, records=rows)
    if write:
        RESULT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(result == load(RESULT), "Changed export review")
    print("Сверка завершённых экспортов. Обнаружено и ложных тревог", counts)
    return result
