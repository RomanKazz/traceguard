"""Audit recorded Windows telemetry and evaluate unseen ransomware families."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

DIRECTORY = Path(__file__).resolve().parents[1] / "recordings" / "threat-traces"
FILES = {
    "iwan-prefixes.jsonl": "ae6fc9682611143737999adacdb910a527cfaa4c31d3f3808b410d1938054979",
    "catak-prefixes.jsonl": "6cd3af6fe21253ef10588dbec9ad01dc348940cbb694bc428733483751b205fb",
    "windows-printservice_admin.log": "494d2ecc8b6ef3387088f6eadd1e25e6d03df159bf461ce314cc7f24245e71a6",
    "windows-printservice_operational.log": "b12a10215b2034ab1bd7e5d0d8ec1a15325fcec531cadab8d4d88f89b02462b7",
}
WRITE_CALLS = {"ntwritefile", "zwwritefile", "writefile", "writefileex"}


def verified(name):
    data = (DIRECTORY / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != FILES[name]:
        raise ValueError(f"Unexpected checksum for {name}")
    return data.decode("utf-8")


def ransomware_folds(groups):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    labels = defaultdict(set)
    for family, traces in groups.items():
        for trace in traces:
            labels[trace].add(family)
    clean = {seq: next(iter(label)) for seq, label in labels.items() if len(label) == 1}
    families = sorted(set(clean.values()) - {"benign"})
    benign = sorted((s for s in clean if clean[s] == "benign"),
                    key=lambda s: hashlib.sha256(s.encode()).digest())
    folds = {}
    for i, family in enumerate(families):
        benign_test = set(benign[i::len(families)])
        test = sorted(s for s in clean if s in benign_test or clean[s] == family)
        train = sorted(clean.keys() - set(test))
        vectorizer = TfidfVectorizer(tokenizer=str.split, token_pattern=None, lowercase=False,
                                     ngram_range=(1, 2), sublinear_tf=True)
        x = vectorizer.fit_transform(train)
        model = LogisticRegression(class_weight="balanced", solver="liblinear", random_state=17)
        model.fit(x, [clean[s] != "benign" for s in train])
        counts = Counter((clean[s] == family, bool(pred))
                         for s, pred in zip(test, model.predict(vectorizer.transform(test))))
        folds[family] = dict(detected=counts[True, True], missed=counts[True, False],
                             false_alarms=counts[False, True], correct_benign=counts[False, False])
    return {"conflicting_prefixes_excluded": len(labels) - len(clean), "families": folds}


def experiment():
    groups = defaultdict(list)
    for row in map(json.loads, verified("iwan-prefixes.jsonl").splitlines()):
        if row["family"] != row["label"]:
            raise ValueError("Conflicting source labels")
        groups[row["family"]].append(" ".join(row["calls"]))
    ml = ransomware_folds(groups)
    for row in map(json.loads, verified("catak-prefixes.jsonl").splitlines()):
        groups[row["family"]].append(" ".join(row["calls"]))
    audit = {}
    for family, traces in sorted(groups.items()):
        distinct = set(traces)
        audit[family] = dict(records=len(traces), distinct_prefixes=len(distinct),
                             prefixes_with_write=sum(bool(WRITE_CALLS.intersection(s.split())) for s in distinct),
                             empty_records=traces.count(""))
    events = {}
    for name in FILES:
        if name.endswith(".log"):
            events[name] = dict(Counter(re.findall(r"^EventCode=(\d+)\s*$", verified(name), re.MULTILINE)))
    return dict(prefix_limit=256, audit=audit, held_out_ransomware=ml, print_service_event_counts=events)


if __name__ == "__main__":
    print(json.dumps(experiment(), indent=2, sort_keys=True))
