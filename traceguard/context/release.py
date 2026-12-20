"""Export numeric traces from complete local sessions. Keep retries visible, omit identifiers."""

from .capture import OUTPUT, check_trial, checksums, read_log
from .evidence import encode
from .features import DEV, PLAN_DATA, TEST
from ..native_suite import load
from ..study.models import require


def export(phase):
    require(phase in ("train", "test"), "Unsupported phase")
    ledger = read_log()["attempts"]
    baseline = next((a for a in ledger if a["status"] == "ok"), None)
    require(baseline is not None, "No local context recordings. Use check without --local")
    first = load(OUTPUT / baseline["id"] / "cases.json")
    rows = []
    attempts = 0
    for entry in ledger:
        if entry["phase"] != phase:
            continue
        slot = len(rows) + 1
        require(entry["slot"] == slot, "Gap or duplicate in attempt history")
        attempts += 1
        if entry["status"] != "ok":
            require(entry["status"] in ("interrupted", "technical"), "Unknown attempt status")
            continue
        folder = OUTPUT / entry["id"]
        require(entry["digests"] == checksums(folder), "Local evidence changed")
        row = check_trial(folder, phase, slot, first)
        row["attempts"] = attempts
        rows.append(encode(row))
        attempts = 0
    require(len(rows) == PLAN_DATA[phase + "_sessions"] and attempts == 0, "Incomplete collection")
    return "".join(rows).encode("utf-8")


def release(phase, verify=False):
    path = DEV if phase == "train" else TEST
    data = export(phase)
    if verify or path.exists():
        require(path.read_bytes() == data, "Published traces differ from the local data")
    else:
        with path.open("xb") as file:
            file.write(data)
    print(f"{path.name}: {len(data)} bytes verified against the local recordings")
