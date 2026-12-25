"""Fit only on development processes. Calibrate on held-out task pairs, never on individual windows."""

from collections import Counter
import json

from .features import PLAN_DATA, PLAN, MODEL, DEV, FREEZE, TEST, NAMES
from .evidence import corpus, encode, evaluate
from ..collection_v2 import digest
from ..early.portable import tree_arrays
from ..native_suite import load
from ..study.models import require

LEARNED = ("name_forest", "tree2", "forest")
CALIBRATED = ("volume", *LEARNED)


def fit(cases, *, prefixes=(), forest_only=False):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier

    config = PLAN_DATA["model"]
    kwargs = dict(random_state=PLAN_DATA["seed"], min_samples_leaf=config["min_samples_leaf"])

    def forest():
        return RandomForestClassifier(
            n_estimators=config["trees"], max_depth=config["max_depth"], n_jobs=1, **kwargs
        )

    active = [c for c in cases if c["windows"]]
    classes = Counter(c["y"] for c in active)
    require(set(classes) == {0, 1}, "A development fold is missing a class")
    total = sum(len(c["windows"]) for c in active)
    x, y, weights = [], [], []
    for c in active:
        count = len(c["windows"])
        weight = total / (2 * classes[c["y"]] * count)
        for w in c["windows"]:
            x.append(w["x"])
            y.append(c["y"])
            weights.append(weight)
    if forest_only:
        return tree_arrays(forest().fit(x, y, sample_weight=weights).estimators_)
    models = {
        "name_forest": forest().fit([v[:3] for v in x], y, sample_weight=weights).estimators_,
        "tree2": [DecisionTreeClassifier(max_depth=2, **kwargs).fit(x, y, sample_weight=weights)],
        "forest": forest().fit(x, y, sample_weight=weights).estimators_,
    }
    for width in prefixes:
        require(0 < width < len(x[0]), "Invalid feature subset")
        models[f"forest{width}"] = forest().fit([v[:width] for v in x], y, sample_weight=weights).estimators_
    return {k: tree_arrays(m) for k, m in models.items()}


def rule_volume(v):
    # A deliberately competitive baseline using the new information.
    # A staged save removes a temporary extension. Otherwise the rule
    # flags unread batches or a sufficient mean relative volume loss.
    if v[2] >= 0.5:
        return 0.0
    return 1.0 if v[3] < 0.5 else v[9]


def calibrate(pairs, *, fp_cost=1):
    """Use process maxima, count unscored processes as negative for every cutoff."""
    n_pos = sum(y for y, _ in pairs)
    n_neg = len(pairs) - n_pos
    require(n_pos and n_neg, "Missing calibration class")

    def key(t):
        tp = sum(y == 1 and p >= t for y, p in pairs)
        tn = sum(y == 0 and p < t for y, p in pairs)
        return tp * n_neg + fp_cost * tn * n_pos, tp, -round(abs(0.5 - t), 8), -t

    return max(PLAN_DATA["cutoffs"], key=key)


def development(cases, expected_groups=len(PLAN_DATA["train"])):
    groups = sorted({c["group"] for c in cases})
    require(groups == list(range(expected_groups)), "Unexpected development folds")
    oof = {k: [] for k in CALIBRATED}
    for group in groups:
        held = [c for c in cases if c["group"] == group]
        training = [c for c in cases if c["group"] != group]
        require(not ({c["job"] for c in held} & {c["job"] for c in training}), "Task leakage")
        weights = fit(training)
        for c in held:
            vectors = [w["x"] for w in c["windows"]]
            oof["volume"].append((c["y"], max(map(rule_volume, vectors), default=0)))
            for key, trees in weights.items():
                oof[key].append((c["y"], max((evaluate(trees, v) for v in vectors), default=0)))
    thresholds = {k: calibrate(pairs) for k, pairs in oof.items()}
    metrics = {}
    for key, pairs in oof.items():
        require(len(pairs) == len(cases), "Incomplete out-of-fold predictions")
        metrics[key] = dict(
            tp=sum(y == 1 and p >= thresholds[key] for y, p in pairs),
            fp=sum(y == 0 and p >= thresholds[key] for y, p in pairs),
        )
    models = fit(cases)
    return models, thresholds, metrics


def freeze():
    from .capture import read_log

    require(
        not TEST.exists()
        and not FREEZE.exists()
        and not MODEL.exists()
        and not any(a["phase"] == "test" for a in read_log()["attempts"]),
        "Model already frozen or test started",
    )
    cases = corpus(DEV, "train")
    models, thresholds, oof = development(cases)
    release = dict(version=2, names=NAMES, threshold=thresholds["forest"], trees=models.pop("forest"))
    MODEL.write_bytes(encode(release).encode())
    record = dict(
        plan_sha256=digest(PLAN),
        train_sha256=digest(DEV),
        model_sha256=digest(MODEL),
        folds=len(PLAN_DATA["train"]),
        processes=len(cases),
        decisions=sum(len(c["windows"]) for c in cases),
        thresholds=thresholds,
        oof=oof,
        baselines=models,
    )
    FREEZE.write_bytes(encode(record).encode())
    print(json.dumps({k: v for k, v in record.items() if k != "baselines"}, indent=2))


def refit():
    reference = load(FREEZE)
    dev = corpus(DEV, "train")
    fitted, thresholds, counts = development(dev)
    original = {**reference["baselines"], "forest": load(MODEL)["trees"]}
    outcomes = {}
    for phase, path in (("train", DEV), ("test", TEST)):
        if not path.exists():
            continue
        windows = [w["x"] for c in corpus(path, phase) for w in c["windows"]]
        for key in LEARNED:
            changes = sum(
                (evaluate(original[key], v) >= reference["thresholds"][key])
                != (evaluate(fitted[key], v) >= thresholds[key])
                for v in windows
            )
            outcomes[f"{phase}_{key}"] = changes
    return dict(
        thresholds=thresholds, oof=counts, same_parameters=fitted == original, changed_decisions=outcomes
    )
