"""Grouped follow-up on Oliveira v1. The input is the verified numeric CSV, never a program."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import json
import math
from pathlib import Path

from . import public_api_benchmark as source
from .collection_v2 import digest
from .native_suite import load
from .study.models import require

DATA = Path(__file__).resolve().parents[1] / "experiments"
PLAN = DATA / "api_groups.json"
RESULTS = DATA / "api_group_results.json"
PREDICTIONS = DATA / "api_group_predictions.csv"
CFG = load(PLAN)
MODELS = tuple(CFG["models"])
LENGTHS = CFG["lengths"]
COLUMNS = [f"{m}_{k}" for k in LENGTHS for m in MODELS] + [f"{m}_limited" for m in MODELS[1:]]
HEADER = ["fold", "group", "label", *COLUMNS]


def grouped_folds(y, group, level):
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    spec = CFG[level]
    split = StratifiedGroupKFold(n_splits=spec["folds"], shuffle=True, random_state=spec["seed"])
    included = np.zeros(len(y), dtype=int)
    for train, test in split.split(np.zeros(len(y)), y, group):
        require(not set(group[train]) & set(group[test]), "Shared prefix group")
        require(set(y[train]) == set(y[test]) == {0, 1}, "Fold without both classes")
        included[test] += 1
        yield train, test
    require((included == 1).all(), "Incomplete grouped validation")


def count_matrix(codes):
    """Fixed vocabulary of published IDs 0..306. No corpus-derived features."""
    import numpy as np

    counts = np.zeros((len(codes), 307), dtype=np.int16)
    np.add.at(counts, (np.arange(len(codes))[:, None], codes), 1)
    return np.column_stack(
        (counts, (counts > 0).sum(axis=1), (codes[:, 1:] != codes[:, :-1]).sum(axis=1), counts.max(axis=1))
    ).astype(np.int16)


def one_condition(x, y):
    """Exact training optimum over all integer thresholds and both directions, including constants."""
    import numpy as np

    pos = int(y.sum())
    neg = len(y) - pos
    require(pos and neg, "Missing training class")
    cuts = int(x.max()) + 2
    hist = []
    for label in (1, 0):
        rows = x[y == label]
        hist.append(np.array([np.bincount(col, minlength=cuts) for col in rows.T]))
    # gt[i,j] counts values in column i greater than or equal to j.
    gt = [z[:, ::-1].cumsum(axis=1)[:, ::-1] for z in hist]
    tp = np.stack((gt[0], pos - gt[0]), axis=-1)
    tn = np.stack((neg - gt[1], gt[1]), axis=-1)
    key = (tp * neg + tn * pos) * (pos + 1) + tp
    feature, cut, side = np.unravel_index(key.argmax(), key.shape)
    return int(feature), int(cut), int(side)


def choose_limit(y, scores):
    """Maximize inner validation recall subject to the predeclared empirical false alarm budget."""
    import numpy as np

    require(len(scores) == len(y) and set(y) == {0, 1} and np.isfinite(scores).all(), "Bad calibration data")
    order = np.argsort(-scores, kind="stable")
    last = np.r_[scores[order][:-1] != scores[order][1:], True]
    tp = y[order].cumsum()[last]
    fp = (1 - y[order]).cumsum()[last]
    thresholds = scores[order][last]
    eligible = np.flatnonzero(fp <= CFG["false_positive_target"] * int((y == 0).sum()))
    # With no feasible positive decision, use an explicit no-alert threshold.
    if not len(eligible) or not tp[eligible[-1]]:
        return dict(cutoff=None, tp=0, fp=0)
    # First occurrence of the best recall gives the fewest FP and highest cutoff.
    i = eligible[tp[eligible].argmax()]
    return dict(cutoff=float(thresholds[i]), tp=int(tp[i]), fp=int(fp[i]))


def fit_predict(x, text, y, train, test):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.tree import DecisionTreeClassifier

    settings = dict(random_state=CFG["seed"], class_weight="balanced")
    scores = {}
    for name, model in [
        ("tree3", DecisionTreeClassifier(max_depth=3, min_samples_leaf=2, **settings)),
        (
            "forest",
            RandomForestClassifier(
                n_estimators=120, min_samples_leaf=2, max_features="sqrt", n_jobs=1, **settings
            ),
        ),
    ]:
        scores[name] = model.fit(x[train], y[train]).predict_proba(x[test])[:, 1]
    for key, order in [("counts", 1), ("pairs", 2)]:
        vectorizer = CountVectorizer(
            tokenizer=str.split, token_pattern=None, lowercase=False, ngram_range=(1, order), min_df=2
        )
        predictors = vectorizer.fit_transform(text[i] for i in train)
        model = LogisticRegression(solver="liblinear", C=1.0, max_iter=1000, **settings)
        model.fit(predictors, y[train])
        require(max(model.n_iter_) < model.max_iter, "Regression failed to converge")
        scores[key] = model.predict_proba(vectorizer.transform(text[i] for i in test))[:, 1]
    return scores


def calibrate(x, text, y, groups, train):
    import numpy as np

    out = {m: np.full(len(train), np.nan) for m in MODELS[1:]}
    for inner, valid in grouped_folds(y[train], groups[train], "inner"):
        scores = fit_predict(x, text, y, train[inner], train[valid])
        for key in out:
            out[key][valid] = scores[key]
    return {m: choose_limit(y[train], p) for m, p in out.items()}


def generate(path):
    import numpy as np
    import sklearn
    from threadpoolctl import threadpool_limits

    require(CFG["csv_sha256"] == source.CSV_SHA256, "Different corpus")
    clean, audit = source.prepare(source.load_csv(path))
    sequences = sorted(clean)
    y = np.array([clean[s] for s in sequences], dtype=np.int64)
    group_names = [" ".join(source.prefix(s)) for s in sequences]
    require(all(len(s.split()) == CFG["group_length"] for s in group_names), "Invalid group key")
    _, groups = np.unique(group_names, return_inverse=True)
    codes = np.array([list(map(int, s.split())) for s in sequences], dtype=np.int16)
    splits = list(grouped_folds(y, groups, "outer"))
    prediction = {col: np.full(len(y), -1, dtype=np.int8) for col in COLUMNS}
    folds = np.zeros(len(y), dtype=np.int8)
    config = [{"rule": {}} for _ in splits]
    with threadpool_limits(limits=1):
        for size in LENGTHS:
            text = [" ".join(s.split()[:size]) for s in sequences]
            x = count_matrix(codes[:, :size])
            for i, (train, test) in enumerate(splits):
                print(f"{size} calls, outer fold {i + 1}/{len(splits)}", flush=True)
                folds[test] = i + 1
                f, t, d = one_condition(x[train], y[train])
                config[i]["rule"][str(size)] = [f, t, d]
                prediction[f"rule_{size}"][test] = (x[test, f] >= t) ^ bool(d)
                if size == 100:
                    limits = calibrate(x, text, y, groups, train)
                    config[i]["limits"] = limits
                scores = fit_predict(x, text, y, train, test)
                for key, score in scores.items():
                    prediction[f"{key}_{size}"][test] = score >= 0.5
                    if size == 100:
                        cutoff = limits[key]["cutoff"]
                        prediction[f"{key}_limited"][test] = False if cutoff is None else score >= cutoff
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(HEADER)
    writer.writerows(zip(folds, groups + 1, y, *(prediction[c] for c in COLUMNS)))
    content = buf.getvalue().encode("ascii")
    record = dict(
        plan_sha256=digest(PLAN),
        predictions_sha256=hashlib.sha256(content).hexdigest(),
        sklearn=sklearn.__version__,
        audit=audit,
        calibration=config,
        summary=summarize(content),
    )
    return content, record


def summarize(content):
    """Dependency-free check of the released fold memberships and held-out predictions."""
    reader = csv.reader(io.StringIO(content.decode("ascii")))
    require(next(reader) == HEADER, "Unexpected columns in the held-out decisions")
    rows = []
    assignment = {}
    expected = set(range(1, CFG["outer"]["folds"] + 1))
    for raw in reader:
        row = tuple(map(int, raw))
        fold, group, label = row[:3]
        require(
            len(row) == len(HEADER)
            and fold in expected
            and group > 0
            and all(val in (0, 1) for val in row[2:]),
            "Malformed prediction row",
        )
        require(assignment.setdefault(group, fold) == fold, "Prefix appears in multiple folds")
        rows.append(row)
    require(
        set(assignment.values()) == expected and set(assignment) == set(range(1, len(assignment) + 1)),
        "Incomplete prefix groups",
    )

    def metrics(subset):
        y = [r[2] for r in subset]
        require(set(y) == {0, 1}, "Missing evaluation class")
        out = {}
        for i, col in enumerate(COLUMNS, 3):
            results = source.summarize(y, [r[i] for r in subset])
            out[col] = {
                key: round(v, 8)
                for key, v in results.items()
                if key
                in ("tp", "tn", "fp", "fn", "balanced_accuracy", "false_positive_rate", "malware_recall")
            }
        return dict(
            total=len(y),
            benign=y.count(0),
            malware=y.count(1),
            groups=len({r[1] for r in subset}),
            performance=out,
        )

    # Supplementary sensitivity check. Some prefixes occur thousands of
    # times. Give every prefix within a class equal weight without refitting.
    by_label = Counter((r[1], r[2]) for r in rows)
    class_groups = Counter(y for _, y in by_label)
    group_rates = {}
    require(set(class_groups) == {0, 1}, "Missing API class")
    for i, col in enumerate(COLUMNS, 3):
        rates = [
            math.fsum((r[i] == label) / by_label[r[1], label] for r in rows if r[2] == label)
            / class_groups[label]
            for label in (0, 1)
        ]
        group_rates[col] = round(sum(rates) / 2, 8)
    diagnostics = dict(
        largest_group=max(Counter(r[1] for r in rows).values()),
        benign_groups=class_groups[0],
        malware_groups=class_groups[1],
        balanced_by_prefix=group_rates,
    )
    return dict(
        pooled=metrics(rows),
        folds=[metrics([r for r in rows if r[0] == k]) for k in sorted(expected)],
        sensitivity=diagnostics,
    )


def check():
    record = load(RESULTS)
    require(
        record["plan_sha256"] == digest(PLAN) and record["predictions_sha256"] == digest(PREDICTIONS),
        "Modified API plan or predictions",
    )
    values = summarize(PREDICTIONS.read_bytes())
    total = values["pooled"]
    require(
        values == record["summary"]
        and total["benign"] == record["audit"]["retained_benign"]
        and total["malware"] == record["audit"]["retained_malware"]
        and len(record["calibration"]) == len(values["folds"]),
        "API summary mismatch",
    )
    for fold, config in zip(values["folds"], record["calibration"]):
        require(
            set(config["limits"]) == set(MODELS[1:]) and set(config["rule"]) == set(map(str, LENGTHS)),
            "Missing calibration record",
        )
        for cutoff in config["limits"].values():
            require(
                0 <= cutoff["fp"] <= CFG["false_positive_target"] * (total["benign"] - fold["benign"])
                and 0 <= cutoff["tp"] <= total["malware"] - fold["malware"]
                and (cutoff["cutoff"] is None or 0 <= cutoff["cutoff"] <= 1),
                "Invalid inner operating point",
            )
    print(f"Windows API. {total['total']} трасс, {total['groups']} групп, {len(values['folds'])} разбиений.")
    print(
        "Сбалансированная точность по 100 вызовам",
        ", ".join(f"{m} {total['performance'][m + '_100']['balanced_accuracy']:.2%}" for m in MODELS),
    )
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "refit", "report"))
    parser.add_argument("--archive", type=Path, default=source.DIRECTORY / "oliveira-v1.zip")
    args = parser.parse_args()
    if args.command == "check":
        check()
        return
    content, record = generate(args.archive)
    if args.command == "report":
        PREDICTIONS.write_bytes(content)
        RESULTS.write_bytes((json.dumps(record, allow_nan=False, indent=2) + "\n").encode())
    else:
        require(PREDICTIONS.read_bytes() == content and load(RESULTS) == record, "API refit differs")
    check()


if __name__ == "__main__":
    main()
