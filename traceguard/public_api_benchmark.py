"""Offline binary classification of Oliveira's published Windows API sequences."""
import argparse
import csv
import hashlib
import io
import json
import re
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

SOURCE = "https://www.kaggle.com/datasets/ang3loliveira/malware-analysis-datasets-api-call-sequences/versions/1"
MEMBER = "dynamic_api_call_sequence_per_malware_100_0_306.csv"
CSV_BYTES = 17949131
CSV_SHA256 = "11005ff6f5007bfee7d60bd0dc2e787f4e77b46f3b0a3d09424421c5339a8406"
DIRECTORY = Path(__file__).resolve().parents[1] / "recordings" / "public-api-benchmark"
HEADER = ["hash", *(f"t_{i}" for i in range(100)), "malware"]


def load_csv(path):
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != [MEMBER] or archive.getinfo(MEMBER).file_size != CSV_BYTES:
            raise ValueError("Unexpected contents of Oliveira v1 archive")
        content = archive.read(MEMBER)
    if hashlib.sha256(content).hexdigest() != CSV_SHA256:
        raise ValueError("CSV fingerprint differs from the verified v1 release")
    return csv.reader(io.StringIO(content.decode("utf-8-sig")))


def prepare(rows):
    if next(rows, None) != HEADER:
        raise ValueError("Unexpected CSV header")
    ids = {str(i) for i in range(307)}
    by_hash = defaultdict(set)
    by_sequence = defaultdict(set)
    raw_labels = Counter()
    for number, row in enumerate(rows, 2):
        if (len(row) != len(HEADER) or not re.fullmatch("[0-9a-fA-F]{32}", row[0])
                or row[-1] not in {"0", "1"} or not ids.issuperset(row[1:-1])):
            raise ValueError(f"Invalid record at line {number}")
        sequence, label = " ".join(row[1:-1]), int(row[-1])
        by_hash[row[0].lower()].add((sequence, label))
        by_sequence[sequence].add(label)
        raw_labels[label] += 1

    # Discard ambiguous sequences using all labels, including rows of ambiguous hashes.
    clean = {}
    for observations in by_hash.values():
        if len(observations) == 1:
            sequence, label = next(iter(observations))
            if len(by_sequence[sequence]) == 1:
                clean[sequence] = label
    stats = {
        "raw_benign": raw_labels[0], "raw_malware": raw_labels[1],
        "unique_hashes": len(by_hash), "unique_sequences": len(by_sequence),
        "ambiguous_hashes": sum(len(v) > 1 for v in by_hash.values()),
        "mixed_label_sequences": sum(len(v) > 1 for v in by_sequence.values()),
        "retained_benign": sum(v == 0 for v in clean.values()),
        "retained_malware": sum(clean.values()),
    }
    return clean, stats


def partition(clean):
    train, test = [], []
    for label in (0, 1):
        sequences = sorted((s for s, y in clean.items() if y == label),
                           key=lambda s: hashlib.sha256(s.encode("ascii")).digest())
        if len(sequences) < 5:
            raise ValueError("Each class needs at least five distinct sequences")
        cutoff = len(sequences) // 5
        test.extend(sequences[:cutoff])
        train.extend(sequences[cutoff:])
    return train, test


def prefix(sequence):
    return tuple(sequence.split()[:20])


def prefix_partition(clean):
    from sklearn.model_selection import StratifiedGroupKFold

    sequences = sorted(clean)
    labels = [clean[s] for s in sequences]
    groups = [" ".join(prefix(s)) for s in sequences]
    # First fold by design. No search over fold scores or class proportions.
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=17)
    train, test = next(folds.split(sequences, labels, groups))
    return [sequences[i] for i in train], [sequences[i] for i in test]


def summarize(labels, predictions):
    pairs = Counter(zip(labels, predictions))
    tn, fp, fn, tp = (pairs[k] for k in [(0, 0), (0, 1), (1, 0), (1, 1)])
    specificity, recall = tn / (tn + fp), tp / (tp + fn)
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, malware_recall=recall,
                benign_specificity=specificity, false_positive_rate=fp / (tn + fp),
                accuracy=(tp + tn) / len(labels), balanced_accuracy=(recall + specificity) / 2,
                malware_precision=tp / (tp + fp) if tp + fp else 0.0)


def evaluate(clean, train, test):
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression

    train_labels, test_labels = [[clean[s] for s in part] for part in (train, test)]
    models = {"majority_class": summarize(test_labels, [Counter(train_labels).most_common(1)[0][0]] * len(test))}
    for name, end in [("counts", 1), ("counts_and_adjacent_pairs", 2)]:
        vectorizer = CountVectorizer(tokenizer=str.split, token_pattern=None, lowercase=False,
                                     ngram_range=(1, end), min_df=2)
        x_train = vectorizer.fit_transform(train)
        model = LogisticRegression(class_weight="balanced", solver="liblinear",
                                   C=1.0, max_iter=1000, random_state=42)
        model.fit(x_train, train_labels)
        if max(model.n_iter_) >= model.max_iter:
            raise RuntimeError("Training reached iteration limit")
        start = time.perf_counter()
        predictions = model.predict(vectorizer.transform(test))
        elapsed = time.perf_counter() - start
        models[name] = dict(**summarize(test_labels, predictions),
                            vocabulary_size=len(vectorizer.vocabulary_),
                            test_batch_seconds=elapsed)
    train_prefixes = {prefix(s) for s in train}
    shared_prefix_count = sum(prefix(s) in train_prefixes for s in test)
    return dict(test_traces_with_prefix_in_train=shared_prefix_count,
                split={name: dict(benign=labels.count(0), malware=labels.count(1),
                                  ordered_sequences_sha256=hashlib.sha256("\n".join(seq).encode()).hexdigest())
                       for name, seq, labels in [("train", train, train_labels), ("test", test, test_labels)]},
                models=models)


def experiment(path):
    import sklearn

    clean, audit = prepare(load_csv(path))
    return dict(source=SOURCE, doi="10.21227/tqqm-aq14", csv_sha256=CSV_SHA256,
                sklearn_version=sklearn.__version__, audit=audit,
                distinct_sequences=evaluate(clean, *partition(clean)),
                disjoint_prefixes_20=evaluate(clean, *prefix_partition(clean)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DIRECTORY / "oliveira-v1.zip")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = json.dumps(experiment(args.archive), indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
