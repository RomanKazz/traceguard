"""Policy for protected paths and known application images."""

from dataclasses import dataclass
import ntpath
from typing import Any, Tuple

from .model import SHA256_RE, windows_path


def is_within(path: str, root: str) -> bool:
    try:
        return ntpath.commonpath((path, root)) == root
    except ValueError:
        return False


@dataclass(frozen=True)
class Policy:
    protected_roots: Tuple[str, ...]
    allowed_image_sha256: frozenset
    burst_file_count: int
    burst_window_seconds: int

    @classmethod
    def from_dict(cls, raw: Any) -> "Policy":
        if not isinstance(raw, dict):
            raise ValueError("policy must be a JSON object")
        roots = raw.get("protected_roots")
        if not isinstance(roots, list) or not roots:
            raise ValueError("protected_roots must be a nonempty list")
        normalized_roots = tuple(windows_path(root) for root in roots)
        hashes = raw.get("allowed_image_sha256", [])
        if not isinstance(hashes, list) or any(
            not isinstance(h, str) or not SHA256_RE.fullmatch(h) for h in hashes
        ):
            raise ValueError("allowed_image_sha256 must be a list of SHA-256 hashes")
        count = raw.get("burst_file_count", 5)
        window = raw.get("burst_window_seconds", 10)
        if isinstance(count, bool) or not isinstance(count, int) or count < 2:
            raise ValueError("burst_file_count must be an integer >= 2")
        if isinstance(window, bool) or not isinstance(window, int) or window < 1:
            raise ValueError("burst_window_seconds must be an integer >= 1")
        return cls(normalized_roots, frozenset(h.lower() for h in hashes), count, window)

    def protected_root_for(self, path: str):
        for root in self.protected_roots:
            if is_within(path, root):
                return root
        return None
