import unittest
from importlib.util import find_spec
from itertools import chain

from traceguard.public_api_benchmark import HEADER, partition, prefix, prefix_partition, prepare, summarize


def row(identity, token, label):
    return [f"{identity:032x}"] + [str(token)] * 100 + [str(label)]


class PublicApiTests(unittest.TestCase):
    def test_conflicts_excluded_before_collapsing_duplicates(self):
        rows = [row(1, 1, 0), row(1, 1, 0), row(2, 1, 0),
                row(3, 2, 0), row(3, 3, 1), row(4, 2, 1), row(5, 4, 1)]
        clean, audit = prepare(chain([HEADER], rows))
        self.assertEqual(clean, {" ".join(["1"] * 100): 0, " ".join(["4"] * 100): 1})
        self.assertEqual(audit["mixed_label_sequences"], 1)
        self.assertEqual(audit["ambiguous_hashes"], 1)
        self.assertEqual(audit["raw_benign"] + audit["raw_malware"], 7)

    def test_invalid_call_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            prepare(iter([HEADER, row(1, 307, 0)]))

    @unittest.skipUnless(find_spec('sklearn'), 'Requires scikit-learn for grouped folds')
    def test_grouped_holdout_preserves_prefix_families(self):
        clean = {" ".join([str(i)] * 20 + [str(j)] * 80): (i + j) % 2
                 for i in range(25) for j in range(4)}
        for split in [partition, prefix_partition]:
            train, test = split(clean)
            self.assertEqual((train, test), split(dict(reversed(list(clean.items())))))
            self.assertFalse(set(train) & set(test))
            self.assertEqual(set(train + test), set(clean))
            self.assertEqual({clean[s] for s in test}, {0, 1})
        self.assertFalse(set(map(prefix, train)) & set(map(prefix, test)))

    def test_majority_baseline_distinguishes_accuracy_from_balanced_accuracy(self):
        result = summarize([0, 1, 1, 1], [1, 1, 1, 1])
        self.assertEqual((result["fp"], result["tn"], result["accuracy"], result["balanced_accuracy"]),
                         (1, 0, 0.75, 0.5))
