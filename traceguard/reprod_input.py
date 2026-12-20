"""Data-only adapter for the six fixed REPROD v9 recordings. No calls to Windows or sample execution."""

from collections import Counter
import hashlib
import mmap
import ntpath
from pathlib import Path
import re
import shutil
import struct
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile

from .context.features import ROOT, CREATE, READ, WRITE, RENAME, DELETE, replay
from .study.models import require

FOLDER = ROOT / "recordings/reprod-pilot"
FREQUENCY = 10_000_000  # Process Monitor time and duration units (100 ns).
DRIVE = re.compile(r"^[A-Za-z]:\\")
U16 = struct.Struct("<H")
U32 = struct.Struct("<I")
LABELS = ["created", "reads", "writes", "renames", "deleted"]


def local(name):
    """Use only fully qualified drive-letter paths. Drop the Windows namespace prefix."""
    if name.startswith(("\\??\\", "\\\\?\\")):
        name = name[4:]
    if "\x00" in name or not DRIVE.match(name):
        return None
    return name.lower()


def detail_string(raw, offset, padding):
    mask = U16.unpack_from(raw, offset)[0]
    width = 1 if mask & 0x8000 else 2
    length = width * (mask & 0x7FFF)
    start = offset + 2 + padding
    require(start + length <= len(raw), "Truncated PML string")
    return raw[start : start + length].decode("ascii" if width == 1 else "utf-16le"), start + length


def rename_target(detail, source_name, aliases=None):
    """Cross-check FILE_RENAME_INFORMATION against the second, normalized PML name.

    The pinned procmon-parser decodes the original path but not both names of
    SetRenameInformationFile. Accept only the observed 64-bit, full-path case.
    """
    source, end = detail_string(detail, 64, 2)
    require(source == source_name, "Source path mismatch")
    count = U32.unpack_from(detail, end + 16)[0]
    require(count > 0 and count % 2 == 0 and count + end + 26 <= len(detail), "Truncated rename data")
    start = end + 20
    dest = local(detail[start : start + count].decode("utf-16le"))
    normalized, _ = detail_string(detail, start + count + 4, 0)
    target, src = local(normalized), local(source_name)
    require(dest and target and src and src != target, "Unverified rename target")
    if dest != target:
        # A legacy All Users path may have been resolved by the recorded system.
        # Check both PML values and the original directory. Never resolve paths on the host.
        prefix = dest[:3] + "users\\all users\\"
        require(
            dest.startswith(prefix)
            and dest[:3] + "programdata\\" + dest[len(prefix) :] == target
            and ntpath.dirname(target) == ntpath.dirname(src)
            and not set(target.split("\\")) & {"", ".", ".."},
            "Unverified rename target",
        )
        if aliases is not None:
            aliases["all_users"] += 1
    return target


def relations(src, dst):
    def extension(name):
        base = ntpath.basename(name)
        return base.rpartition(".")[2] if "." in base else ""

    return (
        int(extension(src) != extension(dst))
        + 2 * int(dst.startswith(src + "."))
        + 4 * int(src.startswith(dst + "."))
    )


def decode_event(reader, data, offset, header, aliases=None):
    """Map only successful operations with semantics needed for the original features."""
    _, _, kind, op, _, _, duration, stamp, status, depth, _, size, _ = header
    if kind != 3 or op not in (20, 23, 24, 26) or status != 0:
        return None
    start = offset + 52 + 8 * depth
    require(size >= 68 and start + size <= len(data), "Invalid file detail block")
    sub = data[start]
    if op == 26 and sub not in (10, 13, 56, 64, 65, 66):
        return None
    event = reader.get_event_at_offset(offset)
    path = local(event.path)
    if path is None:
        return None
    count, target, flags = 0, None, 0
    if op == 20:
        # FILE_CREATED only. Existing opens and new directories do not count.
        outcome = event.details["OpenResult"]
        require(
            outcome in ("Opened", "Created", "Superseded", "Overwritten", "Exists", "DoesNotExist"),
            "Missing create result",
        )
        if outcome != "Created":
            return None
        if U32.unpack_from(data, start + 24)[0] & 1 or U16.unpack_from(data, start + 32)[0] & 16:
            return None
        code = CREATE
    elif op in (23, 24):
        count = event.details["Length"]
        require(type(count) is int and count >= 0, "Invalid operation length")
        code = READ if op == 23 else WRITE
    elif sub in (13, 64):
        if sub == 13:
            require(event.details["Delete"] in ("True", "False"), "Missing disposition")
            if event.details["Delete"] != "True":
                return None
        else:
            _, end = detail_string(data[start : start + size], 64, 2)
            require(end + 4 <= size, "Missing disposition information")
            if not (U32.unpack_from(data, start + end)[0] & 1):
                return None
        code = DELETE
    else:
        target = rename_target(data[start : start + size], event.path, aliases)
        code, flags = RENAME, relations(path, target)
    return stamp + duration, code, path, target, count, flags


def instance(reader, data, selected):
    from procmon_parser.stream_logs_format import CommonEventStruct

    mapping = {}
    failures, aliases = Counter(), Counter()
    records = []

    def key(name):
        return mapping.setdefault(name, len(mapping) + 1)

    for offset in selected:
        header = CommonEventStruct.unpack_from(data, offset)
        try:
            row = decode_event(reader, data, offset, header, aliases)
        except (
            ValueError,
            KeyError,
            TypeError,
            IndexError,
            UnicodeError,
            struct.error,
            OverflowError,
        ) as exc:
            # No partial decisions from a process with unresolved required fields.
            failures[(str(header[3]), type(exc).__name__)] += 1
            continue
        if row is not None:
            t, op, src, dst, count, flags = row
            records.append([t, op, key(src), key(dst) if dst else 0, count, flags])
    records.sort(key=lambda e: e[0])  # input order breaks ties
    if records:
        origin = records[0][0]
        for e in records:
            e[0] -= origin
    counts = Counter(r[1] for r in records)
    issues = [(int(k), error, v) for (k, error), v in sorted(failures.items())]
    windows = [] if failures else [[i, x, v] for i, x, v in replay(records, FREQUENCY)]
    return dict(
        observed=len(selected),
        all_users=aliases["all_users"],
        operations=[counts[k] for k in range(len(LABELS))],
        missing=issues,
        windows=windows,
    )


def extract(file, process_label):
    """Filter by the recorded process table index before decoding any event detail."""
    from procmon_parser.stream_logs_format import PMLStreamReader, CommonEventStruct

    reader = PMLStreamReader(file, should_get_stacktrace=False, should_get_details=True)
    require(
        reader.header.version == 9 and reader.header.is_64bit and CommonEventStruct.size == 52,
        "Unsupported PML header",
    )
    # Process indexes are local to each PML, unlike a PID which may be reused.
    indices = {
        index: []
        for index, process in reader._process_table.items()
        if process.process_name.lower() == process_label.lower()
    }
    if not indices:
        return []
    with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for offset in reader.events_offsets:
            idx = U32.unpack_from(data, offset)[0]
            if idx in indices:
                indices[idx].append(offset)
        return [instance(reader, data, rows) for rows in indices.values()]


def read_recording(path):
    """Open one verified, unencrypted, size-capped PML as an anonymous temporary file."""
    with ZipFile(path) as archive:
        require(len(archive.infolist()) == 1, "Expected a single PML recording")
        item = archive.infolist()[0]
        require(
            re.fullmatch(r"[a-f0-9]{64}\.pml", item.filename)
            and item.compress_type == ZIP_DEFLATED
            and not (item.flag_bits & 1)
            and 0 < item.file_size < 3 * 2**30,
            "Unexpected log member",
        )
        process_label = Path(item.filename).stem + ".exe"
        with tempfile.TemporaryFile(dir=path.parent) as temp, archive.open(item) as source:
            shutil.copyfileobj(source, temp, length=1048576)
            require(temp.tell() == item.file_size, "Truncated PML")
            temp.seek(0)
            return extract(temp, process_label)


def archive_digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(2**20), b""):
            sha.update(block)
    return sha.hexdigest()


def fetch_logs(manifest):
    """Fetch only the six prechecked PML ZIP byte ranges, never a full multipart volume."""
    import urllib.request

    FOLDER.mkdir(exist_ok=True, parents=True)
    for record in manifest["logs"]:
        index, part, start, total = (record[k] for k in ("member", "volume", "offset", "bytes"))
        require(
            type(index) is int
            and 0 <= index <= 405
            and part in range(13)
            and 0 <= start < 2**34
            and 0 < total < 235 * 1024**2,
            "Unrecognized log range",
        )
        dest = FOLDER / f"trace-{index}.zip"
        if dest.exists():
            require(archive_digest(dest) == record["sha256"], "Existing archive differs")
            continue
        suffix = f"z{part + 1:02d}" if part < 12 else "zip"
        url = f"https://zenodo.org/records/8123115/files/pmls_split.{suffix}?download=1"
        end = start + total - 1
        request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
        print("Получаю журнал", index, flush=True)
        with tempfile.TemporaryDirectory(dir=FOLDER) as temp:
            path = Path(temp) / "download"
            with urllib.request.urlopen(request, timeout=120) as resp, path.open("xb") as target:
                require(
                    resp.status == 206
                    and resp.headers.get("Content-Range", "").startswith(f"bytes {start}-{end}/"),
                    "Source did not honor the requested byte range",
                )
                remaining = total
                while remaining:
                    block = resp.read(min(2**20, remaining))
                    require(block, "Partial archive")
                    target.write(block)
                    remaining -= len(block)
            require(archive_digest(path) == record["sha256"], "Downloaded PML archive differs")
            path.replace(dest)
