"""Verify the public numeric tables against the authors' summary and ZIP64 directory tail only."""

import argparse
import csv
import hashlib
import io
from pathlib import Path
import re
import struct
import urllib.request

from . import reprod as pilot
from . import reprod_extension as follow
from .native_suite import load
from .reprod_input import FINAL_BYTES
from .study.models import require

SUMMARY_BYTES = 102_865
TAIL_BYTES = 131_072
ROOT = "https://zenodo.org/records/8123115/files/"
DIRECTORY = struct.Struct("<4s6H3I5H2I")


def get(name, size, offset=0):
    require(
        (name, size, offset)
        in (
            ("summary.csv", SUMMARY_BYTES, 0),
            ("pmls_split.zip", TAIL_BYTES, FINAL_BYTES - TAIL_BYTES),
        ),
        "Unexpected metadata request",
    )
    headers = {"Range": f"bytes={offset}-{offset + size - 1}"} if offset else {}
    request = urllib.request.Request(ROOT + name + "?download=1", headers=headers)
    with urllib.request.urlopen(request, timeout=90) as response:
        if offset:
            require(
                response.status == 206
                and response.headers.get("Content-Range")
                == f"bytes {offset}-{FINAL_BYTES - 1}/{FINAL_BYTES}",
                "The provider did not return just the directory tail",
            )
        data = response.read(size + 1)
        require(len(data) == size, "Incorrect metadata size")
        return data


def entries(tail):
    """The pinned directory has one root folder and 405 stored ZIP members.

    Only the large local-header offsets use the ZIP64 extra field.
    Never write the provider's recorded file names to disk.
    """
    footer = tail.rfind(b"PK\x06\x06")
    require(footer >= 0, "Missing ZIP64 directory")
    _, _, _, _, disk, start_disk, count, total, size, start = struct.unpack_from("<4sQ2H2I4Q", tail, footer)
    pos = footer - size
    require(
        disk == start_disk == 12 and count == total == 406 and start == FINAL_BYTES - len(tail) + pos,
        "Unexpected archive layout",
    )
    for member in range(total):
        h = DIRECTORY.unpack_from(tail, pos)
        pos += DIRECTORY.size
        name = tail[pos : pos + h[10]].decode("ascii")
        extra = tail[pos + h[10] : pos + h[10] + h[11]]
        pos += sum(h[10:13])
        require(h[0] == b"PK\x01\x02" and h[3] == h[4] == 0 and h[8] == h[9], "Changed archive layout")
        if member == 0:
            require(name.endswith("/") and h[8] == 0, "Expected root entry")
            continue
        require(re.fullmatch(r"[a-zA-Z]{4}/[a-f0-9]{64}\.zip", name), "Unexpected directory member")
        header = h[16]
        if header == 0xFFFFFFFF:
            kind, length, header = struct.unpack_from("<HHQ", extra, len(extra) - 12)
            require(kind == 1 and length == 8, "Unexpected ZIP64 field")
        yield member, name[5:-4], h[13], h[8], header
    require(pos == footer, "Directory length mismatch")


def verify(summary, tail, logs):
    source = load(pilot.MANIFEST)
    require(
        hashlib.sha256(summary).hexdigest() == source["summary_sha256"]
        and hashlib.sha256(tail).hexdigest() == source["directory_tail_sha256"],
        "Unexpected source metadata",
    )
    meta = {r["sha256"]: r for r in csv.DictReader(io.StringIO(summary.decode("ascii")))}
    require(len(meta) == source["summary_rows"], "Missing provider annotations")
    catalog, flags = io.StringIO(), io.StringIO()
    table = csv.writer(catalog, lineterminator="\n")
    markers = csv.writer(flags, lineterminator="\n")
    table.writerow(["member", "volume", "bytes", "anomalous", "failed", "file_ops", "new_files"])
    markers.writerow(["member", "density_change"])
    ids = set()
    sizes = {}
    for member, key, disk, size, offset in entries(tail):
        require(key in meta and key not in ids, "Unmatched or duplicate source entry")
        ids.add(key)
        row = meta[key]
        new = row["n.newfiles"]
        delta = row["delta.density"]
        table.writerow(
            [
                member,
                disk,
                size,
                row["anomalous.screenshot"],
                row["failed.pml.extract"],
                int(row["n.fileops"]),
                "" if new == "File Empty" else int(new),
            ]
        )
        markers.writerow([member, "" if delta == "File Empty" else int(float(delta) > 0)])
        sizes[member] = disk, size, offset
    require(
        len(ids) == source["available"]
        and pilot.CATALOG.read_bytes() == catalog.getvalue().encode("ascii")
        and follow.MARKERS.read_bytes() == flags.getvalue().encode("ascii"),
        "Published coverage tables do not match the provider's records",
    )
    for entry in source["logs"] + logs:
        # All 95 checked inner archives follow a 30-byte local header,
        # a 73-byte relative name and 28 bytes of timestamp and owner data.
        disk, size, header = sizes[entry["member"]]
        require(
            (entry["volume"], entry["bytes"], entry["offset"]) == (disk, size, header + 131),
            "A stored range does not match the original directory",
        )
    return len(ids)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--local", type=Path, help="каталог с summary.csv и central.bin")
    source.add_argument("--download", action="store_true", help="прочитать около 234 КБ метаданных Zenodo")
    args = parser.parse_args()
    if args.download:
        summary = get("summary.csv", SUMMARY_BYTES)
        tail = get("pmls_split.zip", TAIL_BYTES, FINAL_BYTES - TAIL_BYTES)
    else:
        summary = (args.local / "summary.csv").read_bytes()
        tail = (args.local / "central.bin").read_bytes()
    _, _, manifest = follow.inputs()
    from .activity.external import manifest as external_logs

    logs = manifest["logs"] + external_logs("holdout") + external_logs("validation")
    count = verify(summary, tail, logs)
    print("Сверены строки исходного каталога", count, "и диапазоны после пилота", len(logs))


if __name__ == "__main__":
    main()
