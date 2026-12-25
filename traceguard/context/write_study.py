"""Reproduce the in-place Windows trial and the retrospective write-only replay."""

from collections import defaultdict
import argparse
import gzip
import json
import re

from . import writes
from .features import ROOT, DATA, PLAN_DATA, WRITE, RENAME, MODEL, TEST, replay as forward
from .evidence import encode, evaluate, tasks
from ..activity.window import MODEL as REVERSE, replay as reverse
from ..collection_v2 import digest
from ..native_suite import load
from ..reprod_input import FREQUENCY, archive_digest, read_recording
from ..study.models import require

SPEC = load(writes.PLAN)
LOCAL = ROOT / "recordings" / SPEC["id"]
LIVE = DATA / "writes_test.jsonl"
EXTERNAL = DATA / "writes_reprod.jsonl.gz"
RESULTS = DATA / "writes_results.json"
BENIGN = DATA / "benign_transfer_events.jsonl"


def lines(path):
    with path.open(encoding="utf-8-sig") as file:
        for line in file:
            yield json.loads(line)


def sanitize(folder):
    """Match the recorded process instance, verify clocks, discard paths, PIDs and absolute time."""
    run = load(folder / "cases.json")
    info = load(folder / "collector-summary.json")
    streams = list(lines(folder / "context-events.jsonl"))
    decisions = list(lines(folder / "write-decisions.jsonl"))
    published = load(folder / "write-publication.json")
    require(
        run["phase"] == "writes"
        and run["plan"] == digest(writes.PLAN)
        and info["write_forest"] == SPEC["model"]
        and not info["failure"]
        and not info["session_still_active"]
        and info["exported_events"] == info["local_scores"] == 0
        and info["write_scores"] == len(decisions) == len(published)
        and len(streams) == len(run["cases"]) == 2 * len(SPEC["pairs"]),
        "Invalid Windows write trial",
    )
    pending = defaultdict(list)
    for row, stamp in zip(decisions, published):
        pending[row["pid"], row["start"]].append((row, stamp))
    cases = {}
    for task in run["cases"]:
        (stream,) = [
            s
            for s in streams
            if s["pid"] == task["pid"]
            and s["start"] <= s["events"][0][0] <= task["begin"] <= s["events"][-1][0]
        ]
        streams.remove(stream)
        events = stream["events"]
        origin = events[0][0]
        require(
            info["ready_qpc"] <= stream["start"]
            and task["last"] <= info["end_qpc"]
            and task["frequency"] == info["qpc_frequency"]
            and not any(e[1] == RENAME for e in events),
            "Unexpected rename or clock",
        )
        # Exclude reads made solely to check the generated output after the last edit.
        stop = max(i for i, e in enumerate(events) if e[1] == WRITE)
        rows = pending.pop((task["pid"], stream["start"]), [])
        cases[task["job"]] = dict(
            count=task["count"],
            seed=task["seed"],
            delay=task["delay"],
            preserved=task["preserved"],
            begin=task["begin"] - origin,
            first=task["first"] - origin,
            last=task["last"] - origin,
            events=[[t - origin, *rest] for t, *rest in events[: stop + 1]],
            scores=[
                [
                    r["index"],
                    r["score"],
                    r["alert"],
                    r["received"] - origin,
                    r["decided"] - origin,
                    t - origin,
                ]
                for r, t in rows
            ],
        )
    require(not pending and not streams, "Unmatched decisions or instances")
    return dict(
        slot=run["slot"],
        frequency=info["qpc_frequency"],
        lost=info["events_lost"],
        watcher_errors=info["watcher_errors"],
        build=[run[k] for k in ("collector", "fixture", "powershell")],
        cases=cases,
    )


def original_sessions():
    sessions = sorted((sanitize(p.parent) for p in LOCAL.glob("*/cases.json")), key=lambda s: s["slot"])
    require(
        [s["slot"] for s in sessions] == list(range(1, SPEC["sessions"] + 1)), "Unexpected write trial slots"
    )
    return "".join(encode(s) for s in sessions).encode()


def verify_case(c, job, slot, frequency, model, indexes):
    pair, y = indexes
    count = PLAN_DATA["counts"][(slot + pair) % len(PLAN_DATA["counts"])]
    delay = PLAN_DATA["pace_ms"][(slot - 1 + 3 * pair) % len(PLAN_DATA["pace_ms"])]
    seed = PLAN_DATA["seed"] + 100 * slot + pair + 20000
    events = c["events"]
    setup = {e[2] for e in events if e[1] == WRITE and e[4] > 0 and e[0] < c["begin"]}
    edited = [e[2] for e in events if e[1] == WRITE and e[4] > 0 and e[0] >= c["first"]]
    require(
        (c["count"], c["delay"], c["seed"], c["preserved"]) == (count, delay, seed, count * (1 - y))
        and 0 <= c["begin"] <= c["first"] <= events[-1][0] <= c["last"]
        and len(edited) == len(set(edited)) == count
        and setup == set(edited)
        and events[0][0] == 0
        and events[-1][1] == WRITE
        and all(e[1] in (0, 1, 2, 4) and e[3] == e[5] == 0 for e in events)
        and all(type(v) is int and v >= 0 for k, v in c.items() if k not in ("events", "scores")),
        "Incomplete in-place transformations for " + job,
    )
    batches = list(writes.replay(events, frequency))
    require(len(c["scores"]) == len(batches), "Missing write decisions")
    last = 0
    for (i, v), (pos, score, alert, received, decided, published) in zip(batches, c["scores"]):
        expected = evaluate(model["trees"], v)
        require(
            all(type(t) is int and 0 <= t < 2**53 for t in (pos, received, decided, published))
            and type(score) in (float, int)
            and i == pos
            and abs(score - expected) < 1e-12
            and alert is (expected >= model["threshold"])
            and c["first"] <= events[i][0] <= received <= decided <= published
            and last <= published,
            "Write replay differs from Windows",
        )
        last = published


def first(batches, model):
    forest = rule = None
    for t, v in batches:
        require(
            len(v) == 7
            and all(type(x) in (float, int) and 0 <= x <= (2 if j == 5 else 1) for j, x in enumerate(v)),
            "Invalid write inputs",
        )
        if forest is None and evaluate(model["trees"], v) >= model["threshold"]:
            forest = t
        if rule is None and writes.rule(v) >= model["rule"]:
            rule = t
    return forest, rule


def summary(rows):
    counts = dict(
        total=len(rows),
        scored=sum(row["batches"] > 0 for row in rows),
        batches=sum(row["batches"] for row in rows),
    )
    for label in (0, 1):
        group = [r for r in rows if r["y"] == label]
        counts["loss" if label else "normal"] = dict(
            n=len(group), **{k: sum(r[k] for r in group) for k in ("prior", "forest", "rule", "union")}
        )
    return counts


def windows(path, model):
    before, after = load(MODEL), load(REVERSE)
    jobs = {job: (i, y) for i, pair in enumerate(SPEC["pairs"]) for y, job in enumerate(pair)}
    rows = []
    sessions = list(lines(path))
    if path == LIVE:
        require(
            len(sessions) == SPEC["sessions"]
            and len(jobs) == 2 * len(SPEC["pairs"])
            and all(re.fullmatch("[0-9a-f]{64}", v) for v in sessions[0]["build"])
            and len(sessions[0]["build"]) == 3,
            "Incomplete live data",
        )
    for slot, s in enumerate(sessions, 1):
        freq = s["frequency"]
        require(s["lost"] == 0 and s["slot"] == slot, "Session loss or gap")
        if path == LIVE:
            require(
                set(s["cases"]) == set(jobs) and s["build"] == sessions[0]["build"], "Changed live fixtures"
            )
        for job, c in s["cases"].items():
            events = c["events"]
            if path == LIVE:
                verify_case(c, job, slot, freq, model, jobs[job])
                y = jobs[job][1]
            else:
                y = tasks("test", slot)[job][1] if path == TEST else 0
            prior = any(
                evaluate(before["trees"], v) >= before["threshold"] for _, _, v in forward(events, freq)
            )
            prior = prior or any(
                evaluate(after["trees"], v) >= after["threshold"] for _, v in reverse(events, freq)
            )
            batches = [(events[i][0], v) for i, v in writes.replay(events, freq)]
            a, b = first(batches, model)
            row = dict(
                slot=slot,
                job=job,
                y=y,
                batches=len(batches),
                prior=prior,
                forest=a is not None,
                rule=b is not None,
                union=prior or a is not None,
            )
            if path == LIVE and a is not None:
                t = next(score[-1] for score in c["scores"] if score[2])
                row.update(ms=(t - c["first"]) * 1000 / freq, timely=t < c["last"])
            rows.append(row)
    result = summary(rows)
    if path == LIVE:
        result.update(
            timely=sum(r["y"] and r.get("timely", False) for r in rows),
            watcher_errors=sum(s["watcher_errors"] for s in sessions),
        )
    return dict(counts=result, rows=rows)


def cohorts():
    from ..activity.external import manifest

    prior = load(DATA / "activity_results.json")["reused_logs"]["records"]
    yield "extension", load(DATA / "reprod_extension_logs.json")["logs"], prior
    for series in ("holdout", "validation"):
        yield series, manifest(series), load(DATA / f"reprod_{series}_results.json")["records"]


def recording(events):
    return dict(
        events=len(events),
        paths=len({e[2] for e in events if e[1] == WRITE and e[4]}),
        batches=[[events[i][0], v] for i, v in writes.replay(events, FREQUENCY)],
    )


def check_archive(series, record, streams):
    k = record["member"]
    file = ROOT / "recordings" / ("reprod-" + series) / f"trace-{k}.zip"
    require(
        file.stat().st_size == record["bytes"] and archive_digest(file) == record["sha256"],
        "Unexpected PML archive",
    )
    events = read_recording(file, expected_size=record["pml_bytes"], activity=True)
    require([recording(e) for e in events] == streams, "Different write batches from PML")


def external(model, source=False):
    summaries = {}
    seen = set()
    with gzip.open(EXTERNAL, "rt", encoding="utf-8") as evidence:
        for series, logs, prior in cohorts():
            require(len(logs) == len(prior), "Incomplete PML cohort")
            rows = []
            for record, old in zip(logs, prior):
                k = record["member"]
                item = json.loads(evidence.readline())
                streams = item["instances"]
                require(
                    k not in seen
                    and item["member"] == k == old["member"]
                    and len(streams) == old["instances"],
                    "Different PML instances",
                )
                seen.add(k)
                if source:
                    check_archive(series, record, streams)
                    print("REPROD", k, "совпадает", flush=True)
                clocks = []
                for instance in streams:
                    batches = instance["batches"]
                    require(
                        0 <= instance["paths"] <= instance["events"]
                        and len(batches) * writes.COUNT <= instance["events"]
                        and (not batches or instance["paths"] >= writes.COUNT)
                        and all(type(t) is int and 0 <= t < 2**53 for t, _ in batches)
                        and all(a[0] <= b[0] for a, b in zip(batches, batches[1:])),
                        "Invalid write batch clock or counts",
                    )
                    a, b = first(batches, model)
                    clocks.append(
                        dict(
                            paths=instance["paths"],
                            batches=len(batches),
                            forest_s=None if a is None else a / FREQUENCY,
                            rule_s=None if b is None else b / FREQUENCY,
                        )
                    )
                original = old["combined" if series == "extension" else "original_combined"]
                forest = any(c["forest_s"] is not None for c in clocks) if streams else None
                baseline = any(c["rule_s"] is not None for c in clocks) if streams else None
                require(
                    (type(original) is bool if streams else original is None), "Unattributed PML decision"
                )
                rows.append(
                    dict(
                        member=k,
                        prior=original,
                        forest=forest,
                        rule=baseline,
                        union=original or forest,
                        instances=clocks,
                    )
                )
            known = [r for r in rows if r["instances"]]
            summaries[series] = dict(
                known=len(known),
                unknown=[r["member"] for r in rows if not r["instances"]],
                added=[r["member"] for r in known if r["forest"] and not r["prior"]],
                missed=[r["member"] for r in known if not r["union"]],
                counts={name: sum(r[name] for r in known) for name in ("prior", "forest", "rule", "union")},
                rows=rows,
            )
        require(len(seen) == 49 and not evidence.readline(), "Unexpected number of write recordings")
    return summaries


def result(model, source=False):
    return dict(
        inputs={p.name: digest(p) for p in (writes.MODEL, writes.PLAN, LIVE, TEST, BENIGN, EXTERNAL)},
        live=windows(LIVE, model),
        context=windows(TEST, model),
        benign=windows(BENIGN, model),
        reprod=external(model, source),
    )


def check(*, refit=False, exact=False, local=False, source=False):
    model = writes.frozen()
    if local:
        require(original_sessions() == LIVE.read_bytes(), "Local ETW evidence differs")
    data = result(model, source)
    require(data == load(RESULTS), "Different write study results")
    if refit or exact:
        candidate = writes.train()
        if exact:
            require(encode(candidate).encode() == writes.MODEL.read_bytes(), "Write forest changed")
        require(
            candidate["threshold"] == model["threshold"] and candidate["rule"] == model["rule"],
            "Different write cutoffs",
        )
        # A refit on a different architecture may change ties. Require the same decisions.
        for path in (LIVE, TEST, BENIGN):
            for s in lines(path):
                for c in s["cases"].values():
                    for _, v in writes.replay(c["events"], s["frequency"]):
                        require(
                            (evaluate(candidate["trees"], v) >= candidate["threshold"])
                            == (evaluate(model["trees"], v) >= model["threshold"]),
                            "Write refit changed a decision",
                        )
        require(external(candidate) == data["reprod"], "Different external write alerts after refit")
    for group in ("live", "context", "benign"):
        c = data[group]["counts"]
        positive = c["loss"]
        detections = f"обнаружений {positive['forest']}/{positive['n']}, " if positive["n"] else ""
        print(
            f"Запись без переименования ({group}). Запусков {c['total']}, оценок {c['batches']}, "
            f"{detections}ложных тревог {c['normal']['forest']}/{c['normal']['n']}."
        )
    for group, r in data["reprod"].items():
        print(
            f"REPROD {group}. Было {r['counts']['prior']}, с учётом записи {r['counts']['union']} из {r['known']}."
        )
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="store_true", help="also reread all 49 local REPROD archives")
    parser.add_argument("--local", action="store_true", help="verify the original ETW trial")
    parser.add_argument("--refit", action="store_true", help="repeat training on development runs")
    check(**vars(parser.parse_args()))
