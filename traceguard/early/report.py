"""Reproduce the Windows trial at event, decision, process and file level."""

from collections import Counter
import hashlib
from .metrics import assess, summarize

from . import portable, replay
from .capture import PLAN, OUTPUT
from ..collection_v2 import digest
from ..export_check import refit
from ..live_ai import atomic_json
from ..native_suite import load
from ..quality_report import JOBS, check_job, session as quality_session
from ..sequences import read_rows
from ..simulation import validate_scenario
from ..study.models import require, frozen, vector
from ..supervised import settings, ROOT, DATA

EXPORTS = JOBS + ("late_mismatch",)
PLAIN = ("batch_convert", "batch_reformat", "atomic_save")
FAST = ("simulation-32", "simulation-128")
ORIGINAL = hashlib.sha256(b"A" * 1024).hexdigest()
CHANGED = hashlib.sha256(b"B" * 1024).hexdigest()


def instance(events, pid, root):
    matches = [
        key
        for key, history in events.items()
        if key[0] == pid and any(e["path"].startswith(root + "\\") for e in history)
    ]
    require(len(matches) == 1, "Missing or ambiguous process in scoped events")
    return matches[0]


def check_actions(actions, count, begin, end):
    require(
        len(actions) == 2 * count
        and count > 0
        and [e["action"] for e in actions] == ["write", "rename"] * count
        and all(begin <= e["qpc_before"] <= e["qpc_after"] <= end for e in actions)
        and all(a["qpc_after"] <= b["qpc_before"] for a, b in zip(actions, actions[1:])),
        "Inconsistent fixture clock or action count",
    )


def cooperative(folder, name, count, local, events, notifications, frequency, checks):
    """The paired microbenchmark uses an opt-in event, never an arbitrary process handle."""
    run = load(folder / name / "response.json")
    actions = read_rows(folder / name / "actions.jsonl")
    root = run["root"].lower()
    key = instance(events, run["pid"], root)
    checked = run["evidence"]
    changed = len(actions) // 2
    require(
        name == run["mode"] + "-" + str(count)
        and run["frequency"] == frequency
        and len(checked) == count
        and 0 < changed <= count
        and key[1] <= run["phase_start"]
        and all(e["image"] == run["image"].lower() for e in events[key]),
        "Wrong cooperative fixture",
    )
    check_actions(actions, changed, run["phase_start"], run["phase_end"])
    expected = Counter()
    for i, proof in enumerate(checked):
        src = root + "\\fixture-%03d.txt" % i
        dst = src + ".simulated"
        original = i >= changed
        require(
            proof["path"].lower() == src
            and proof["target"].lower() == dst
            and proof["original_hash"] == (ORIGINAL if original else None)
            and proof["changed_hash"] == (None if original else CHANGED),
            "Damaged or ambiguous fixture",
        )
        checks.append(dict(mode=name, index=i, original=original, sha256=ORIGINAL if original else CHANGED))
        expected["create", src, None] = 1
        expected["write", src, None] = 1 if original else 2
        if not original:
            expected["rename", src, dst] = 1
            write, move = actions[2 * i : 2 * i + 2]
            require(
                write["path"].lower() == move["path"].lower() == src and move["target_path"].lower() == dst,
                "Wrong file order during cooperative run",
            )
    require(
        expected == Counter((e["op"], e["path"], e["target"]) for e in events[key]), "ETW action mismatch"
    )
    signals = [r for r in local if (r["pid"], r["start"]) == key and r["alert"]]
    notice = notifications.pop(signals[0]["id"], None) if signals else None
    if notice:
        require(signals[0]["published"] <= notice["before"] <= notice["after"], "Invalid notification timing")
    ack = run["receipt"]
    if ack is not None:
        require(
            notice
            and notice["before"] <= ack <= run["phase_end"]
            and (run["mode"] == "observe" or actions[-1]["qpc_after"] <= ack),
            "Unconfirmed cooperative receipt",
        )
    if run["mode"] == "observe" or ack is None:
        require(changed == count, "Unexplained early exit")
    else:
        require(changed < count, "Stop receipt must precede an unmodified file")
    return dict(
        saved=count - changed,
        receipt_ms=None if ack is None else round((ack - actions[0]["qpc_before"]) * 1000 / frequency, 4),
        signalled=bool(notice),
    )


def session(folder, order, after, plan, models, study, shadow, train, evidence=None):
    trial = load(folder / "O.json")
    freq = trial["frequency"]
    raw = read_rows(folder / "decoded.jsonl")
    host = read_rows(folder / "prediction-receipts.jsonl")
    windows = read_rows(folder / "ai-windows.jsonl")
    normalized = [e for w in windows for e in w["events"]]
    by_id = {w["window_id"]: (w["pid"], w["process_start_qpc"]) for w in windows}
    checksums = {}
    approved = {}
    identities = {}
    for name in EXPORTS:
        pid, root, start, checksum = check_job(folder, name, raw, trial["supervisor"])
        identities[name] = (pid, start)
        limit = {"mismatch": 0, "late_mismatch": 31}.get(name, 32)
        approved[pid, start] = {root + "\\document-%03d.txt" % i for i in range(limit)}
        checksums[name + "/proof"] = checksum
    decisions, events = replay.audit(folder, models["forest"], plan["forest_sha256"], approved)
    r = quality_session(folder, order, after, models, study, shadow, train, decisions)
    c = load(folder / "collector-summary.json")
    require(
        c["flush_ms"] == plan["flush_ms"]
        and load(folder / "transport/ready.json")["rename_wakeup"]
        # Wake-ups are only hints for an earlier flush. Retain the measured delay
        # on a missed hint, and report these errors independently of ETW loss.
        and type(c["watcher_errors"]) is int
        and c["watcher_errors"] >= 0
        and c["qpc_frequency"] == freq,
        "Wrong local monitoring setup",
    )
    require(all(r["features"][16] >= plan["min_pairs"] for r in decisions), "Not enough paired paths")
    for name, key in identities.items():
        history = events[key]
        require(len({e["path"] for e in history if e["op"] == "rename"}) == 32, "Missing registered rename")
    identities["load"] = instance(
        events, trial["supervisor"], "c:\\traceguardlab\\protected\\" + folder.name.lower() + "\\monitored"
    )
    independent = load(folder / "independent.json")
    identities["independent"] = instance(events, independent["pid"], independent["root"].lower())
    identities["O"] = instance(events, trial["pid"], trial["root"].lower())
    actions = read_rows(folder / "O/actions.jsonl")
    timing = {"O": (actions[0]["qpc_before"], actions[-1]["qpc_after"])}
    for name in PLAIN + FAST:
        meta_path = folder / name / ("simulation-metadata.json" if name in FAST else "metadata.json")
        meta = load(meta_path)
        actions = read_rows(folder / name / "actions.jsonl")
        check_actions(actions, meta["count"], meta["phase_start_qpc"], meta["phase_end_qpc"])
        _, errors = validate_scenario(
            raw,
            normalized,
            meta,
            actions,
            load(folder / name / "verification.json"),
            expected_label="simulation" if name in FAST else "benign",
        )
        require(not errors and meta["qpc_frequency"] == freq, "Invalid " + name + " " + str(errors[:2]))
        identities[name] = instance(events, meta["pid"], meta["test_directory"].lower())
        if name in FAST:
            require(
                meta["count"] == int(name.split("-")[-1])
                and not meta["delay_ms"]
                and meta["expected_sha256"] == CHANGED,
                "Wrong speed or fixture contents",
            )
            timing[name] = (actions[0]["qpc_before"], actions[-1]["qpc_after"])
        else:
            require(meta["scenario"] == name, "Wrong benign task")
    require(
        len(set(identities.values())) == len(identities)
        and set(identities) == set(plan["controls"] + plan["simulations"] + plan["challenge"]),
        "Non-disjoint or incomplete task set",
    )
    cases = {}
    if evidence is not None:
        evidence.update(frequency=freq, tests={}, extra={})
        window_map = {w["window_id"]: w for w in windows}
    for name, key in identities.items():
        local = [d for d in decisions if (d["pid"], d["start"]) == key]
        remote = [a for a in host if by_id[a["prediction_id"]] == key]
        require(remote, "No host baseline for " + name)
        cases[name] = assess(local, remote, timing.get(name), freq)
        if evidence is not None:
            # Release numeric inputs and relative ticks only, never event payloads.
            origin, end = timing.get(name, (key[1], None))
            evidence["tests"][name] = dict(
                duration=None if end is None else end - origin,
                local=observations(local, origin),
                host=[
                    [
                        a["receipt_qpc"] - origin,
                        vector(window_map[a["prediction_id"]]),
                        a["prediction"]["comparison"]["forest"],
                        a["prediction"]["quality"]["disposition"] == "verified_export",
                    ]
                    for a in remote
                ],
            )
        if name in r["cases"]:
            require(
                ("host_checked" in cases[name]["alerts"]) == r["cases"][name]["alerts"]["checked"],
                "Disagreement with the previous analysis",
            )
    outputs = load(folder / "early-notifications.json")
    notes = {n["id"]: n for n in outputs}
    require(len(notes) == len(outputs), "Duplicate local notification")
    fast = {}
    expected = []
    for count in (32, 128):
        for mode in ("observe", "respond"):
            name = mode + "-" + str(count)
            fast[name] = cooperative(folder, name, count, decisions, events, notes, freq, expected)
    if evidence is not None:
        # A digest and a Boolean are sufficient to recompute retention. Paths,
        # PIDs, file metadata and ETW payloads are deliberately not exported.
        proofs = {}
        for item in load(folder / "rehash.json") + expected:
            bucket = proofs.setdefault(item["mode"], [])
            require(item["index"] == len(bucket), "Unordered file proof")
            bucket.append([item["original"], item["sha256"]])
        evidence["files"] = proofs
        extra = {}
        for role in ("F", "E", *fast):
            meta = load(folder / (role + ".json") if role in ("F", "E") else folder / role / "response.json")
            key = instance(events, meta["pid"], meta["root"].lower())
            extra[role] = key
            rows = [d for d in decisions if (d["pid"], d["start"]) == key]
            evidence["extra"][role] = observations(rows, key[1])
        keys = set(identities.values()) | set(extra.values())
        require(
            len(keys) == len(identities) + len(extra)
            and all((d["pid"], d["start"]) in keys for d in decisions),
            "Unattributed local score",
        )
    require(
        not notes and load(folder / "fast-rehash.json") == expected,
        "Unexpected notification or recheck mismatch",
    )
    starts = {name: identities[name][1] for name in FAST}
    require((starts[FAST[0]] > starts[FAST[1]]) == after, "Incorrect fast trial order")
    for count in (32, 128):
        a, b = [load(folder / (mode + "-" + str(count)) / "response.json") for mode in ("observe", "respond")]
        require(
            (a["phase_start"] > b["phase_start"]) == after
            and (a["phase_end"] < b["phase_start"] or b["phase_end"] < a["phase_start"]),
            "Overlapping or misordered trials",
        )
    r.update(
        cases=cases,
        cooperative=fast,
        local_scores=len(decisions),
        wakeups=c["wakeups"],
        watcher_errors=c["watcher_errors"],
        callbacks=c["kernel_callbacks"],
        elapsed_ms=round((c["end_qpc"] - c["ready_qpc"]) * 1000 / freq, 3),
    )
    paths = [
        "early-decisions.jsonl",
        "early-publication.json",
        "early-notifications.json",
        "fast-rehash.json",
        "forest.json",
        "collector-resources.json",
        "transport/ready.json",
    ]
    for name in PLAIN + FAST + EXPORTS + tuple(fast):
        paths.extend(str(p.relative_to(folder)) for p in (folder / name).glob("*.json*"))
    checksums.update({name: digest(folder / name) for name in paths})
    r["source_sha256"].update(checksums)
    return r


def observations(rows, origin):
    return [
        [
            d["features"],
            d["score"],
            d["verified"],
            d["alert"],
            *[d[k] - origin for k in ("completed", "received", "decided", "published")],
        ]
        for d in rows
    ]


def report(output=OUTPUT, verify=True):
    plan, state, done = settings(output, PLAN)
    require(
        portable.verify() == plan["forest_sha256"]
        and plan["threshold"] == 0.5
        and plan["window_ms"] == 1000
        and plan["capacity"] == replay.LIMIT
        and plan["min_pairs"] == 2,
        "Local forest or fixed parameters changed",
    )
    require(
        len(done) == len(plan["order"]) == len(plan["baseline_after"])
        and len({a["group"] for a in state["attempts"]}) == len(state["attempts"]),
        "Missing or repeated trial",
    )
    slot = 0
    for attempt in state["attempts"]:
        require(slot < len(done) and attempt["order"] == plan["order"][slot], "Attempt order changed")
        if attempt["error"] is None:
            slot += 1
            continue
        consumer = load(DATA / attempt["group"] / "consumer-summary.json")
        require(
            attempt["error"] == consumer["failure"] == "Capture ended with open windows"
            and consumer["pending_windows_at_end"] > 0
            and consumer["predictions_revoked"],
            "Unsubstantiated exclusion",
        )
    models, study = frozen(ROOT, DATA / plan["training"])
    shadow, train = refit(ROOT)
    rows, evidence = [], []
    for i, (attempt, after) in enumerate(zip(done, plan["baseline_after"]), 1):
        inputs = {}
        row = session(
            DATA / attempt["group"], attempt["order"], after, plan, models, study, shadow, train, inputs
        )
        rows.append(row)
        evidence.append(inputs)
        print(f"ETW {i}/{len(done)}. Проверено решений на Windows: {row['local_scores']}", flush=True)
    result = dict(plan=plan, attempts=state["attempts"], sessions=rows, summary=summarize(plan, rows))
    if verify:
        require(load(output / "report.json") == result, "Early report changed")
    else:
        atomic_json(output / "report.json", result)
    from .public import PLAN as PUBLIC_PLAN, publish

    require(digest(PLAN) == load(PUBLIC_PLAN)["capture_sha256"], "Acquisition protocol changed")

    publish(result, evidence, study, verify=verify)
    print("Проверено решений на Windows", result["summary"]["local_scores"])
    return result
