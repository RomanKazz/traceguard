"""Portable replay of de-identified numeric data. No joblib loading, ETW or network."""

from collections import Counter
import hashlib
import json
import math
import struct

from .metrics import assess, summarize
from .portable import PROJECT, FILE
from ..collection_v2 import digest
from ..features import FEATURE_NAMES
from ..native_suite import load
from ..study.models import EXTRA, require

FOLDER = PROJECT / "experiments"
TRAIN = FOLDER / "early_training.json"
RESULT = FOLDER / "early_results.json"
EVIDENCE = FOLDER / "early_vectors.jsonl"
PLAN = FOLDER / "early.json"
EXCLUSIONS = {"Capture ended with open windows": "open_windows"}
FIELDS = (
    "order",
    "modes",
    "events_lost",
    "baseline_ms",
    "monitored_ms",
    "baseline_after",
    "collector_cpu_ms",
    "collector_peak_bytes",
    "cases",
    "cooperative",
    "local_scores",
    "wakeups",
    "watcher_errors",
    "callbacks",
    "elapsed_ms",
)


def public_set(project, plan):
    from ..study.models import training

    samples, _ = training(project, plan)
    groups, processes, rows = {}, {}, []
    for key, label, vector in samples:
        group = groups.setdefault(key[0], len(groups) + 1)
        process = processes.setdefault(key, len(processes) + 1)
        rows.append([group, process, label, vector])
    return dict(columns=["session", "process", "simulation", "features"], rows=rows)


def emit(path, content, verify):
    expected = content.encode("utf-8")
    if verify:
        require(path.read_bytes() == expected, "Stale public data in " + path.name)
    else:
        path.write_bytes(expected)


def windows_session(session, evidence, plan):
    """Select paired Windows trials without changing any original measurements."""
    modes = plan["modes"]
    methods = set(plan["methods"])
    row = {k: session[k] for k in FIELDS}
    row["order"] = "".join(k for k in session["order"] if k in modes)
    row["modes"] = {
        k: {key: value for key, value in session["modes"][k].items() if key != "scored_windows"}
        for k in modes
    }
    row["cases"] = {}
    for name, case in session["cases"].items():
        selected = dict(case)
        for key in ("alerts", "timely"):
            if key in case:
                selected[key] = [k for k in case[key] if k in methods]
        if "latency_ms" in case:
            selected["latency_ms"] = {k: v for k, v in case["latency_ms"].items() if k in methods}
        row["cases"][name] = selected
    trials = set(modes) | set(session["cooperative"])
    vectors = dict(
        frequency=evidence["frequency"],
        tests={k: dict(duration=t["duration"], local=t["local"]) for k, t in evidence["tests"].items()},
        extra={k: v for k, v in evidence["extra"].items() if k in trials},
        files={k: v for k, v in evidence["files"].items() if k in trials},
    )
    row["local_scores"] -= sum(len(v) for k, v in evidence["extra"].items() if k not in trials)
    return row, vectors


def publish(result, evidence, study, verify=True):
    """Explicit allow-list so directories, command lines and wall clocks stay private."""
    train = public_set(PROJECT, study)
    compact = lambda x: json.dumps(x, separators=(",", ":"), allow_nan=False)
    emit(TRAIN, compact(train) + "\n", verify)
    plan = load(PLAN)
    require(len(evidence) == len(result["sessions"]), "Missing session evidence")
    rows, vectors = zip(*(windows_session(s, e, plan) for s, e in zip(result["sessions"], evidence)))
    emit(EVIDENCE, "".join(compact(x) + "\n" for x in vectors), verify)
    attempts = [
        ["".join(k for k in a["order"] if k in plan["modes"]), EXCLUSIONS[a["error"]] if a["error"] else "ok"]
        for a in result["attempts"]
    ]
    output = dict(
        version=2,
        plan=digest(PLAN),
        vectors=digest(EVIDENCE),
        train=digest(TRAIN),
        attempts=attempts,
        sessions=rows,
        summary=summarize(plan, rows),
    )
    emit(RESULT, json.dumps(output, indent=2, ensure_ascii=False, allow_nan=False) + "\n", verify)
    check()


def model(plan):
    require(digest(FILE) == plan["forest_sha256"], "Different portable forest")
    forest = load(FILE)
    require(
        forest["version"] == 1
        and forest["origin"] == plan["freeze_sha256"]
        and forest["names"] == list(FEATURE_NAMES) + list(EXTRA)
        and len(forest["trees"]) == 100,
        "Invalid forest schema",
    )
    for tree in forest["trees"]:
        require(0 < len(tree) <= 63, "Tree exceeds depth budget")
        for i, node in enumerate(tree):
            if len(node) == 1:
                require(math.isfinite(node[0]) and 0 <= node[0] <= 1, "Invalid leaf")
            else:
                require(
                    len(node) == 4
                    and type(node[0]) is int
                    and 0 <= node[0] < 17
                    and math.isfinite(node[1])
                    and all(type(x) is int and i < x < len(tree) for x in node[2:]),
                    "Invalid split",
                )
    return forest["trees"]


def numeric(vector):
    require(
        len(vector) == 17
        and all(type(x) in (float, int) and math.isfinite(x) and 0 <= x < 1e30 for x in vector),
        "Invalid numeric features",
    )


def score(trees, vector):
    numeric(vector)
    x = struct.unpack("<17f", struct.pack("<17f", *vector))
    total = 0.0
    for tree in trees:
        node = tree[0]
        while len(node) > 1:
            node = tree[node[2] if x[node[0]] <= node[1] else node[3]]
        total += node[0]
    return total / len(trees)


def replay_rows(rows, name, trees):
    local = []
    last = -1
    for x, p, verified, alert, done, received, decided, published in rows:
        prob = score(trees, x)
        require(
            type(verified) is bool
            and type(alert) is bool
            and abs(prob - p) < 1e-12
            and alert == (prob >= 0.5 and not verified)
            and x[16] >= 2
            and (not verified or name in ("batch_export", "slow", "lines", "late_mismatch")),
            "Invalid local prediction in " + name,
        )
        require(
            all(type(t) is int for t in (done, received, decided, published))
            and 0 <= done <= received <= decided <= published
            and last <= received,
            "Invalid decision timing in " + name,
        )
        last = published
        local.append(
            dict(
                features=x,
                score=prob,
                verified=verified,
                alert=alert,
                completed=done,
                received=received,
                decided=decided,
                published=published,
            )
        )
    return local


def check_files(session, files):
    """Reconstruct counts from the independent per-file recheck, including partial writes."""
    for size, trials in ((1024, session["cooperative"]), (1048576, session["modes"])):
        original = hashlib.sha256(b"A" * size).hexdigest()
        changed = hashlib.sha256(b"B" * size).hexdigest()
        for name, result in trials.items():
            saved = partial = 0
            limit = 32 if size > 1024 else int(name.split("-")[-1])
            require(len(files[name]) == limit, "Unexpected number of file proofs")
            for same_path, sha in files[name]:
                require(
                    type(same_path) is bool
                    and isinstance(sha, str)
                    and len(sha) == 64
                    and all(x in "0123456789abcdef" for x in sha),
                    "Invalid file proof",
                )
                if same_path and sha == original:
                    saved += 1
                elif same_path or sha != changed:
                    partial += 1
            require(
                saved == result["saved"] and partial == result.get("partial", 0),
                "Unverified file count for " + name,
            )
    require(set(files) == set(session["modes"]) | set(session["cooperative"]), "Unexpected trial")


def replay_session(session, evidence, plan, trees):
    frequency = evidence["frequency"]
    names = set(plan["controls"] + plan["simulations"] + plan["challenge"])
    require(
        set(evidence["tests"]) == set(session["cases"]) == names and type(frequency) is int and frequency > 0,
        "Incomplete scenario set",
    )
    count = 0
    for name, row in evidence["tests"].items():
        local = replay_rows(row["local"], name, trees)
        count += len(local)
        duration = row["duration"]
        require(
            set(row) == {"duration", "local"}
            and (
                (type(duration) is int and duration > 0) if name in plan["simulations"] else duration is None
            ),
            "Unexpected test clock",
        )
        actual = assess(local, [], (0, duration) if duration else None, frequency)
        require(actual == session["cases"][name], "First alert or delay differs for " + name)
    require(
        set(evidence["extra"]) == {"E", "observe-32", "observe-128", "respond-32", "respond-128"},
        "Incomplete intervention set",
    )
    for name, rows in evidence["extra"].items():
        local = replay_rows(rows, name, trees)
        count += len(local)
        if name == "E" and session["modes"]["E"]["stopped"]:
            require(any(r["alert"] for r in local), "Intervention without a local alert")
    require(count == session["local_scores"] and not session["events_lost"], "Missing scores or event loss")
    require(set(session["modes"]) == set("OE") and len(session["cooperative"]) == 4, "Missing file evidence")
    check_files(session, evidence["files"])
    for k, m in session["modes"].items():
        require(
            0 <= m["saved"] <= m["saved"] + m["partial"] <= plan["file_count"]
            and (m["stopped"] or m["saved"] == m["partial"] == 0)
            and (k != "O" or not m["stopped"]),
            "Inconsistent supervised result",
        )
    for name, m in session["cooperative"].items():
        limit = int(name.split("-")[-1])
        require(
            0 <= m["saved"] < limit
            and (
                m["saved"] == 0
                or (name.startswith("respond-") and m["signalled"] and m["receipt_ms"] is not None)
            ),
            "Inconsistent cooperative result",
        )
    return count


def comparison_vectors():
    """Include *all* training, comparison and intervention inputs in a refit audit."""
    for _, _, _, x in load(TRAIN)["rows"]:
        yield x
    with EVIDENCE.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            for test in row["tests"].values():
                for local in test["local"]:
                    yield local[0]
            for extra in row["extra"].values():
                for local in extra:
                    yield local[0]


def compare_refit(fitted, actual, strict=False):
    """Separate exact model reproduction from agreement on this finite corpus."""
    import numpy as np

    reference = load(FILE)["trees"]
    generated = json.loads(actual)["trees"]
    trees_changed = sum(a != b for a, b in zip(reference, generated))
    exact = actual.encode() == FILE.read_bytes()
    vectors = list(comparison_vectors())
    target = np.array([score(reference, x) for x in vectors])
    new = fitted.predict_proba(np.asarray(vectors, dtype=np.float32))[:, 1]
    changed = int(np.count_nonzero((target >= 0.5) != (new >= 0.5)))
    error = float(np.max(np.abs(target - new)))
    print("SHA-256", hashlib.sha256(actual.encode()).hexdigest())
    print(
        f"Отличаются деревья {trees_changed}/100, классы {changed}/{len(vectors)}, "
        f"наибольшее отличие оценки {error:.12g}."
    )
    if exact:
        print("Обучение на 175 окнах воспроизвело все 100 деревьев байт в байт.")
    else:
        print(
            "Повторное обучение дало другие параметры. Для опубликованных результатов "
            "используется исходная модель."
        )
    require(not strict or exact, "Byte-exact model reproduction failed")
    require(changed == 0 and np.isfinite(error), "Refitted predictions changed")
    return exact, error


def validate_training(data, plan, refit=False, strict=False):
    processes = {}
    samples = []
    groups = set()
    for group, process, y, x in data["rows"]:
        numeric(x)
        require(
            type(group) is type(process) is type(y) is int
            and group > 0
            and process > 0
            and y in (0, 1)
            and processes.setdefault(process, (group, y)) == (group, y),
            "Mixed training labels or groups",
        )
        groups.add(group)
        samples.append((process, y, x))
    require(
        len(groups) == 17 and len(processes) == 86 and Counter(y for _, y, _ in samples) == {0: 53, 1: 122},
        "Different training set",
    )
    if refit:
        from ..study.models import fit_samples
        from .portable import serialize

        study = load(FOLDER / "comparison.json")
        models, _ = fit_samples(samples, study)
        actual = serialize(models["forest"], study, plan["freeze_sha256"])
        compare_refit(models["forest"], actual, strict)


def check(refit=False, strict=False):
    plan, result = load(PLAN), load(RESULT)
    trees = model(plan)
    require(
        result["version"] == 2
        and result["plan"] == digest(PLAN)
        and result["vectors"] == digest(EVIDENCE)
        and result["train"] == digest(TRAIN),
        "Public evidence or plan changed",
    )
    validate_training(load(TRAIN), plan, refit or strict, strict)
    sessions = result["sessions"]
    i = 0
    for order, status in result["attempts"]:
        require(
            i < len(sessions) and order == plan["order"][i] and status in {"ok", *EXCLUSIONS.values()},
            "Missing, repeated or misordered attempt",
        )
        i += status == "ok"
    require(
        i == len(sessions) == len(plan["order"]) == len(plan["baseline_after"]) == 12, "Incomplete test set"
    )
    evidence = EVIDENCE.read_text(encoding="utf-8").splitlines()
    require(len(evidence) == i, "Incomplete decision log")
    total = 0
    for row, text, order, after in zip(sessions, evidence, plan["order"], plan["baseline_after"]):
        require(
            set(row) == set(FIELDS) and row["order"] == order and row["baseline_after"] == after,
            "Scenario order",
        )
        total += replay_session(row, json.loads(text), plan, trees)
    summary = summarize(plan, sessions)
    require(summary == result["summary"], "Published summary differs")
    early = summary["methods"]["early"]
    print(
        f"{i} сеансов, {total} локальных оценок. Обнаружено {early['total_tp']}/{3 * i}, "
        f"вовремя {early['total_timely']}/{3 * i}, ложных тревог {early['total_fp']}/{8 * i}."
    )
    print("Сохранено исходных файлов в парных запусках", {k: v["total"] for k, v in summary["paced"].items()})
    return summary
