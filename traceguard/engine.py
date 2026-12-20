"""Rule baseline for protected file activity."""

from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import List

from .model import FileEvent
from .policy import Policy


@dataclass(frozen=True)
class Alert:
    timestamp_utc: str
    rule: str
    process_instance: str
    pid: int
    image_path: str
    path: str
    detail: str

    def to_dict(self):
        return asdict(self)


class RuleEngine:
    def __init__(self, policy: Policy):
        self.policy = policy
        self._changes = OrderedDict()
        self._last_time = None

    def _starts_burst(self, instance, path, now):
        cutoff = now - timedelta(seconds=self.policy.burst_window_seconds)
        # Both maps are ordered by last activity. Discard idle process lifetimes.
        while self._changes:
            oldest = next(iter(self._changes.values()))
            if next(reversed(oldest.values())) >= cutoff:
                break
            self._changes.popitem(last=False)

        paths = self._changes.setdefault(instance, OrderedDict())
        self._changes.move_to_end(instance)
        while paths and next(iter(paths.values())) < cutoff:
            paths.popitem(last=False)
        threshold = self.policy.burst_file_count
        was_active = len(paths) >= threshold
        paths[path] = now
        paths.move_to_end(path)
        # Older paths expire before all of the latest N distinct paths.
        if len(paths) > threshold:
            paths.popitem(last=False)
        return not was_active and len(paths) == threshold

    def process(self, event: FileEvent) -> List[Alert]:
        if self._last_time is not None and event.timestamp < self._last_time:
            raise ValueError("Events must be in chronological order")
        self._last_time = event.timestamp
        if event.success is False:
            return []
        affected = [event.path]
        if event.target_path is not None:
            affected.append(event.target_path)
        protected = [(path, self.policy.protected_root_for(path)) for path in affected]
        protected = [(path, root) for path, root in protected if root is not None]
        if not protected:
            return []

        now = event.timestamp
        instance = event.process_instance
        alerts = []
        seen_paths = set()
        for path, root in protected:
            if path in seen_paths:
                continue
            seen_paths.add(path)
            if event.image_sha256 not in self.policy.allowed_image_sha256:
                alerts.append(Alert(now.isoformat(), "policy_violation", instance,
                                    event.pid, event.image_path, path,
                                    "image hash is absent or not allowed for {}".format(root)))

        # A rename changes one file even when both its old and new paths are protected.
        activity_path = protected[0][0]
        if self._starts_burst(instance, activity_path, now):
            alerts.append(Alert(now.isoformat(), "mass_change", instance,
                                event.pid, event.image_path, activity_path,
                                "{} distinct protected files in {} seconds".format(
                                    self.policy.burst_file_count, self.policy.burst_window_seconds)))
        return alerts
