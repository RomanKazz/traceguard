"""Input contract for normalized file activity events."""

from dataclasses import dataclass
from datetime import datetime, timezone
import ntpath
import re
from typing import Any, Optional


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ACTIONS = {"create", "write", "rename", "delete"}


def parse_utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    try:
        # .NET/ETW emits 100 ns precision; Python datetime stores microseconds.
        compatible = re.sub(r"\.(\d+)(?=Z$|[+-]\d{2}:\d{2}$)",
                            lambda match: "." + match.group(1)[:6].ljust(6, "0"), value)
        parsed = datetime.fromisoformat(compatible.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid ISO 8601 timestamp: {!r}".format(value)) from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def windows_path(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("path must be a nonempty string")
    normalized = ntpath.normcase(ntpath.normpath(value))
    drive, tail = ntpath.splitdrive(normalized)
    if not drive or not tail.startswith("\\"):
        raise ValueError("path must include a drive or UNC share: {!r}".format(value))
    return normalized


@dataclass(frozen=True)
class FileEvent:
    timestamp: datetime
    pid: int
    process_start: datetime
    image_path: str
    image_sha256: Optional[str]
    action: str
    path: str
    target_path: Optional[str]
    source: str
    success: Optional[bool]

    @property
    def process_instance(self) -> str:
        return "{}@{}".format(self.pid, self.process_start.isoformat())

    @classmethod
    def from_dict(cls, raw: Any) -> "FileEvent":
        if not isinstance(raw, dict):
            raise ValueError("event must be a JSON object")
        try:
            timestamp = parse_utc(raw["timestamp_utc"])
            process_start = parse_utc(raw["process_start_utc"])
            pid = raw["pid"]
            image_path = windows_path(raw["image_path"])
            action = raw["action"]
            path = windows_path(raw["path"])
            source = raw["source"]
        except KeyError as exc:
            raise ValueError("missing event field: {}".format(exc.args[0])) from exc
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            raise ValueError("pid must be a nonnegative integer")
        if not isinstance(action, str) or action not in ACTIONS:
            raise ValueError("unsupported action: {!r}".format(action))
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a nonempty string")
        if process_start > timestamp:
            raise ValueError("process start cannot be later than event")
        image_sha256 = raw.get("image_sha256")
        if image_sha256 is not None:
            if not isinstance(image_sha256, str) or not SHA256_RE.fullmatch(image_sha256):
                raise ValueError("image_sha256 must contain 64 hexadecimal digits")
            image_sha256 = image_sha256.lower()
        target_path = raw.get("target_path")
        if action == "rename":
            if target_path is None:
                raise ValueError("rename event requires target_path")
            target_path = windows_path(target_path)
        elif target_path is not None:
            raise ValueError("target_path is only valid for rename")
        success = raw.get("success")
        if success is not None and not isinstance(success, bool):
            raise ValueError("success must be true, false, or null")
        return cls(timestamp, pid, process_start, image_path, image_sha256,
                   action, path, target_path, source, success)
