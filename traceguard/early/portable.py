"""Lossless portable export of the original fitted binary forest. No refitting."""

import json
from pathlib import Path

from ..features import FEATURE_NAMES
from ..collection_v2 import digest
from ..study.models import frozen, require, EXTRA

PROJECT = Path(__file__).resolve().parents[2]
DATA = PROJECT / "recordings"
SOURCE = DATA / "comparison-v1"
FILE = PROJECT / "experiments/early_forest.json"


def model_text():
    models, plan = frozen(PROJECT, SOURCE)
    return serialize(models["forest"], plan, digest(SOURCE / "freeze.json"))


def serialize(model, plan, origin):
    names = list(FEATURE_NAMES) + list(EXTRA)
    require(
        model.n_features_in_ == len(names) == 17
        and model.classes_.tolist() == [0, 1]
        and plan["threshold"] == 0.5,
        "Only the reference binary forest is supported",
    )
    record = dict(version=1, origin=origin, names=names, trees=tree_arrays(model.estimators_))
    return json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n"


def tree_arrays(estimators):
    """Portable binary class probabilities, without estimator metadata or pickle."""
    trees = []
    for estimator in estimators:
        tree = estimator.tree_
        nodes = []
        for i in range(tree.node_count):
            left, right = int(tree.children_left[i]), int(tree.children_right[i])
            if left == right == -1:
                probs = tree.value[i, 0]
                nodes.append([float(probs[1] / probs.sum())])
            else:
                nodes.append([int(tree.feature[i]), float(tree.threshold[i]), left, right])
        trees.append(nodes)
    return trees


def verify():
    require(model_text().encode() == FILE.read_bytes(), "Guest forest differs from original fitted model")
    return digest(FILE)


if __name__ == "__main__":
    FILE.write_text(model_text(), encoding="utf-8")
    print(verify())
