"""Additional descriptive replay of the exact 31 historical recordings. No downloads."""

from collections import Counter
import gzip
import json

from .window import DATA, NAMES, replay
from ..context.evidence import encode
from ..native_suite import load
from ..reprod_extension import LOCAL, RESULTS as PREVIOUS, inputs
from ..reprod_input import FREQUENCY, archive_digest, read_recording
from ..study.models import require

VECTORS = DATA / "activity_reprod.jsonl.gz"


def summarize(events):
    # The live observer starts collecting ancillary evidence at the first scoped I/O.
    first = next((i for i, e in enumerate(events) if e[1] < 5), len(events))
    counts = Counter(e[1] for e in events)
    windows = [[i + first, v] for i, v in replay(events[first:], FREQUENCY)]
    return dict(counts=[counts[k] for k in range(8)], before_file=first, windows=windows)


def extract(row):
    path = LOCAL / ("trace-%d.zip" % row["member"])
    require(
        path.stat().st_size == row["bytes"] and archive_digest(path) == row["sha256"],
        "Unexpected archive contents",
    )
    return read_recording(path, expected_size=row["pml_bytes"], memory=True, activity=True)


def rows(reader=extract):
    for entry in inputs()[-1]["logs"]:
        index = entry["member"]
        instances = [summarize(events) for events in reader(entry)]
        print("REPROD", index, "окон", sum(len(item["windows"]) for item in instances), flush=True)
        yield encode(dict(member=index, instances=instances)).encode()


def source():
    """Compare decompressed bytes, independent of the platform gzip implementation."""
    with gzip.open(VECTORS, "rb") as stream:
        for expected in rows():
            require(stream.readline() == expected, "Changed PML activity evidence")
        require(not stream.read(1), "Unexpected extra archive entry")
    print("Все 31 журнала совпали с пересчётом из исходных архивов.")


def records():
    original = load(PREVIOUS)["records"]
    with gzip.open(VECTORS, "rb") as stream:
        for ref in original:
            row = json.loads(stream.readline())
            require(
                set(row) == {"member", "instances"}
                and row["member"] == ref["member"]
                and len(row["instances"]) == len(ref["instances"]),
                "Wrong activity cohort",
            )
            for part, old in zip(row["instances"], ref["instances"]):
                n = part["counts"]
                require(
                    set(part) == {"counts", "before_file", "windows"}
                    and len(n) == 8
                    and all(type(k) is int and k >= 0 for k in n)
                    and n[:5] == old["operations"]
                    and sum(n) <= old["observed"]
                    and type(part["before_file"]) is int
                    and 0 <= part["before_file"] <= sum(n[5:]),
                    "Inconsistent activity counts",
                )
                last = -1
                require(len(part["windows"]) <= min(n[2], n[3]), "Impossible reverse window count")
                for i, v in part["windows"]:
                    require(
                        type(i) is int
                        and last < i < sum(n)
                        and len(v) == len(NAMES)
                        and all(
                            type(a) in (float, int) and 0 <= a <= (2 if j == 8 else 1)
                            for j, a in enumerate(v)
                        )
                        and all(a in (0, 1) for a in v[17:]),
                        "Invalid activity vector",
                    )
                    last = i
            yield row, ref
        require(not stream.read(1), "Unexpected log")
