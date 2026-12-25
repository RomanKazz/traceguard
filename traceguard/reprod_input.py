"""Data-only adapter for fixed REPROD v9 recordings. No calls to Windows or sample execution."""

from collections import Counter
from contextlib import nullcontext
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
INDEX = struct.Struct("<IB")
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


def short_parent(raw, normalized):
    """Recognize one *possible* 8.3 directory spelling. This alone does not establish identity."""
    a, b = raw.split("\\"), normalized.split("\\")
    if len(a) != len(b) or a[0] != b[0] or a[-1] != b[-1] or set(a + b) & {"", ".", ".."}:
        return False
    diff = [(x, y) for x, y in zip(a, b) if x != y]
    return (
        len(diff) == 1
        and re.fullmatch(r"[a-z0-9]{6}~[1-9]", diff[0][0]) is not None
        and re.fullmatch(r"[a-z0-9 ]{9,}", diff[0][1]) is not None
        and diff[0][0][:6] == diff[0][1].replace(" ", "")[:6]
    )


def unambiguous_targets(aliases, mapping, records):
    """For a short directory spelling, both paths must yield *identical* numeric events.

    The raw spelling cannot occur elsewhere. The normalized path must occur
    just once in the entire process. Either choice then gets the same fresh
    ID. The three relation bits are checked independently at decode time.
    """
    pairs = [k for k in aliases if isinstance(k, tuple)]
    if not pairs:
        return True
    uses = Counter(i for event in records for i in event[2:4] if i)
    return all(
        aliases[raw, target] == 1 and raw not in mapping and uses[mapping.get(target)] == 1
        for raw, target in pairs
    ) and len({raw for raw, _ in pairs}) == len(pairs)


def rename_target(detail, source_name, aliases=None):
    """Cross-check FILE_RENAME_INFORMATION against the second, normalized PML name.

    The pinned procmon-parser decodes the original path but not both names of
    SetRenameInformationFile. Accept only the observed 64-bit, full-path case.
    """
    source, end = detail_string(detail, 64, 2)
    require(source == source_name, "Source path mismatch")
    count = U32.unpack_from(detail, end + 16)[0]
    require(count > 0 and count % 2 == 0 and count + end + 22 <= len(detail), "Truncated rename data")
    start = end + 20
    dest = local(detail[start : start + count].decode("utf-16le"))
    # REPROD contains two layouts: the compact duplicate follows either
    # immediately or after a four-byte field. Reject ambiguous records.
    candidates = set()
    for padding in (0, 4):
        try:
            compact, _ = detail_string(detail, start + count + padding, 0)
        except (ValueError, struct.error):
            continue
        if local(compact):
            candidates.add(local(compact))
    require(len(candidates) == 1, "Missing or ambiguous name")
    target, src = candidates.pop(), local(source_name)
    require(dest and target and src and src != target, "Unverified rename target")
    if dest != target and aliases is not None and short_parent(dest, target):
        require(src != dest and relations(src, dest) == relations(src, target), "Different rename evidence")
        aliases[dest, target] += 1
    elif dest != target:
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


def instance(reader, data, selected, *, activity=False):
    from procmon_parser.stream_logs_format import CommonEventStruct

    mapping = {}
    failures, aliases = Counter(), Counter()
    records = []
    signals = []

    def key(name):
        return mapping.setdefault(name, len(mapping) + 1)

    for offset in selected:
        header = CommonEventStruct.unpack_from(data, offset)
        if activity and header[8] == 0:
            # Only successful process creation and registry mutation counts.
            # No command line, registry key or value is decoded for this channel.
            event = ACTIVITY_CODES.get((header[2], header[3]))
            if event is not None:
                signals.append([header[7] + header[6], event, 0, 0, 0, 0])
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
    if not unambiguous_targets(aliases, mapping, records):
        failures["26", "AmbiguousAlias"] += 1
    if activity:
        require(not failures, "Cannot replay an incomplete activity stream")
        # A simultaneous ancillary event never precedes a file completion.
        records.extend(signals)
    records.sort(key=lambda e: e[0])  # input order breaks ties
    if records:
        origin = records[0][0]
        for e in records:
            e[0] -= origin
    if activity:
        return records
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


def offsets(table, count, begin, end):
    """Decode 5-byte offsets in recording order, including events above 4 GiB.

    The pinned reader discards the fifth byte. A high address can be
    followed by a low one, so inferring wrapping from order loses events.
    """
    require(len(table) == INDEX.size * count, "Unexpected PML index size")
    for low, high in INDEX.iter_unpack(table):
        offset = low | (high << 32)
        if offset < begin or offset + 52 > end:
            raise ValueError("PML event outside the event area")
        yield offset


ACTIVITY_CODES = {(1, 1): 5, (2, 4): 6, (2, 9): 7, (2, 10): 7}


def extract(file, process_label, *, activity=False):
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
    buf = (
        nullcontext(file)
        if isinstance(file, mmap.mmap)
        else mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
    )
    with buf as data:
        h = reader.header
        end = h.events_offsets_array_offset
        table = data[end : h.process_table_offset]
        for offset in offsets(table, h.number_of_events, h.events_offset, end):
            idx = U32.unpack_from(data, offset)[0]
            if offset >= 2**32 or idx in indices:
                # Check the class and the entire variable-length detail area
                # before accepting high addresses or selected process events.
                header = CommonEventStruct.unpack_from(data, offset)
                require(
                    1 <= header[2] <= 5 and offset + 52 + 8 * header[9] + header[11] <= end,
                    "Invalid PML event header",
                )
            if idx in indices:
                indices[idx].append(offset)
        return [instance(reader, data, rows, activity=activity) for rows in indices.values()]


def read_recording(path, *, expected_size=None, memory=False, activity=False):
    """Use one anonymous buffer. Larger recordings require an explicit size from the manifest."""
    with ZipFile(path) as archive:
        require(len(archive.infolist()) == 1, "Expected a single PML recording")
        item = archive.infolist()[0]
        require(
            re.fullmatch(r"[a-f0-9]{64}\.pml", item.filename)
            and item.compress_type == ZIP_DEFLATED
            and not (item.flag_bits & 1)
            and 0 < item.file_size < 6 * 2**30
            and (item.file_size < 3 * 2**30 if expected_size is None else item.file_size == expected_size),
            "Unexpected log member",
        )
        process_label = Path(item.filename).stem + ".exe"
        buf = mmap.mmap(-1, item.file_size) if memory else tempfile.TemporaryFile(dir=path.parent)
        with buf as temp, archive.open(item) as source:
            shutil.copyfileobj(source, temp, length=1048576)
            require(temp.tell() == item.file_size, "Truncated PML")
            temp.seek(0)
            return extract(temp, process_label, activity=activity)


def archive_digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(2**20), b""):
            sha.update(block)
    return sha.hexdigest()


PART_BYTES = 10 * 1024**3
FINAL_BYTES = 4_929_941_525
MAX_LOG_BYTES = 500 * 1024**2


def ranges(part, start, size):
    """Translate a validated byte span to ranges of the published multipart archive."""
    require(
        all(type(x) is int for x in (part, start, size))
        and 0 <= part <= 12
        and 0 <= start < (PART_BYTES if part < 12 else FINAL_BYTES)
        and 0 < size < MAX_LOG_BYTES
        and part * PART_BYTES + start + size <= 12 * PART_BYTES + FINAL_BYTES,
        "Unrecognized log range",
    )
    while size > 0:
        volume_size = PART_BYTES if part < 12 else FINAL_BYTES
        length = min(volume_size - start, size)
        yield part, start, start + length - 1, volume_size
        size -= length
        part += 1
        start = 0


def receive_range(target, url, left, right, volume_size):
    """Retry a broken transfer from the first missing byte in the current temporary file."""
    import time
    import urllib.request
    from http.client import IncompleteRead
    from urllib.error import URLError

    failures = 0
    while left <= right:
        end = min(right, left + 16 * 1024**2 - 1)
        request = urllib.request.Request(url, headers={"Range": f"bytes={left}-{end}"})
        try:
            with urllib.request.urlopen(request, timeout=120) as resp:
                require(
                    resp.status == 206
                    and resp.headers.get("Content-Range") == f"bytes {left}-{end}/{volume_size}",
                    "Source did not honor the requested byte range",
                )
                while left <= end:
                    block = resp.read(min(65536, end - left + 1))
                    if not block:
                        raise IncompleteRead(b"", end - left + 1)
                    require(len(block) <= end - left + 1, "Oversized archive response")
                    target.write(block)
                    left += len(block)
            failures = 0
        except (ConnectionError, TimeoutError, IncompleteRead, URLError) as exc:
            if isinstance(exc, URLError) and not isinstance(exc.reason, (ConnectionError, TimeoutError)):
                raise
            if failures >= 3:
                raise
            time.sleep(2**failures)
            failures += 1


def fetch_archive(record, folder):
    """Read only fixed ranges into a temporary file. Publish only after digest verification."""
    index, part, start, total = (record[k] for k in ("member", "volume", "offset", "bytes"))
    require(type(index) is int and 1 <= index <= 405, "Unrecognized record")
    requests = list(ranges(part, start, total))
    dest = folder / f"trace-{index}.zip"
    if dest.exists():
        require(
            dest.stat().st_size == total and archive_digest(dest) == record["sha256"],
            "Existing archive differs",
        )
        return dest
    print("Получаю журнал", index, flush=True)
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        path = Path(temp) / "download"
        with path.open("xb") as target:
            for volume, left, right, volume_size in requests:
                suffix = f"z{volume + 1:02d}" if volume < 12 else "zip"
                url = f"https://zenodo.org/records/8123115/files/pmls_split.{suffix}?download=1"
                receive_range(target, url, left, right, volume_size)
        require(
            path.stat().st_size == total and archive_digest(path) == record["sha256"],
            "Downloaded PML archive differs",
        )
        path.replace(dest)
    return dest


def fetch_logs(manifest):
    FOLDER.mkdir(exist_ok=True, parents=True)
    for record in manifest["logs"]:
        fetch_archive(record, FOLDER)
