"""Shared ETW checks and publication for independent Windows workload series."""

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Callable
import uuid

from .evidence import encode
from .features import PLAN_DATA, replay
from ..collection_v2 import digest
from ..native_suite import load
from ..study.models import require


@dataclass(frozen=True)
class Series:
    phase: str
    plan: Path
    model: Path
    events: Path
    local: Path
    counts: Callable
    frozen: Callable
    evaluate: Callable

    @property
    def log(self):
        return self.local / "attempts.json"

    def read_trial(self, folder, slot):
        """Match launcher intervals and process generations before discarding PIDs and absolute time."""
        expected = self.counts(slot)
        batch = load(folder / "cases.json")
        info = load(folder / "collector-summary.json")
        require(
            batch["phase"] == self.phase
            and batch["slot"] == slot
            and batch["plan"] == digest(self.plan)
            and info["local_forest"] == PLAN_DATA["original_model_sha256"]
            and info["context_forest"] == digest(self.model)
            and info["events_lost"] == info["exported_events"] == 0
            and not info["failure"]
            and not info["session_still_active"]
            and info["flush_ms"] == 25,
            "Invalid control study session",
        )
        require(
            len(batch["cases"]) == len(expected) and {c["job"] for c in batch["cases"]} == set(expected),
            "Incomplete controls",
        )

        def lines(name):
            return [json.loads(line) for line in (folder / name).read_text(encoding="utf-8-sig").splitlines()]

        streams = lines("context-events.jsonl")
        decisions = lines("early-decisions.jsonl")
        published = load(folder / "early-publication.json")
        require(info["local_scores"] == len(decisions) == len(published), "Missing control decisions")
        used, cases = set(), {}
        frequency = info["qpc_frequency"]
        for c in batch["cases"]:
            name = c["job"]
            require(
                c["verified"] is True
                and c["count"] == expected[name]
                and info["ready_qpc"] <= c["begin"] <= c["end"] <= info["end_qpc"],
                "Unverified output or clock",
            )
            matches = [s for s in streams if s["pid"] == c["pid"] and c["begin"] <= s["start"] <= c["end"]]
            require(len(matches) == 1 and matches[0]["events"], "Missing or ambiguous process for " + name)
            stream = matches[0]
            events = stream["events"]
            begin = events[0][0]
            require(stream["start"] <= begin <= events[-1][0] <= info["end_qpc"], "Unexpected event times")
            normalized = [[e[0] - begin, *e[1:]] for e in events]
            rows = [r for r in decisions if r["pid"] == stream["pid"] and r["start"] == stream["start"]]
            windows = list(replay(normalized, frequency))
            require(len(rows) == len(windows), "Inconsistent alert counts for " + name)
            scores = []
            for (i, x, v), r in zip(windows, rows):
                require(
                    not r["verified"]
                    and r["id"] not in used
                    and i == r["index"]
                    and events[i][0] == r["completed"]
                    and r["completed"] <= r["received"] <= r["decided"] <= published[r["id"] - 1]
                    and x == r["features"]
                    and len(r["vector"]) == len(v)
                    and all(abs(a - b) < 1e-12 for a, b in zip(v, r["vector"])),
                    "Inconsistent control inputs",
                )
                scores.append([i, r["score"], r["priority"], r["priorityAlert"]])
                used.add(r["id"])
            cases[name] = dict(
                events=normalized, scores=scores, program=c["program"], output=c.get("receipt")
            )
        require(used == set(range(1, len(published) + 1)), "Unattributed prediction in controls")
        return dict(
            slot=slot,
            frequency=frequency,
            lost=info["events_lost"],
            watcher_errors=info["watcher_errors"],
            build=[batch[k] for k in ("collector", "fixture", "powershell")],
            cases=cases,
        )

    def collect(self, single=False):
        from .capture import run_guest, checksums
        from ..live_ai import atomic_json

        model, cutoffs = self.frozen()
        self.local.mkdir(exist_ok=True, parents=True)
        state = load(self.log) if self.log.exists() else dict(plan=digest(self.plan), attempts=[])
        require(
            not self.events.exists() and state["plan"] == digest(self.plan),
            "This series has closed or changed",
        )
        done = [r for r in state["attempts"] if r["status"] == "ok"]
        for entry in done:
            require(
                entry["digests"] == checksums(self.local / entry["id"]), "Stored control receipts changed"
            )
        for slot in range(len(done) + 1, load(self.plan)["sessions"] + 1):
            token = uuid.uuid4().hex
            attempt = dict(slot=slot, id=token, status="interrupted")
            state["attempts"].append(attempt)
            atomic_json(self.log, state)
            try:
                print("Control session", slot, flush=True)
                run_guest(self.phase, slot, token)
                sample = self.read_trial(self.local / token, slot)
                list(self.evaluate(sample, slot, model, cutoffs))
                state.setdefault("build", sample["build"])
                require(state["build"] == sample["build"], "Control binaries changed")
                attempt.update(status="ok", digests=checksums(self.local / token))
                print("Verified", len(sample["cases"]), "control jobs", flush=True)
            except Exception as exc:
                attempt.update(status="technical", reason=type(exc).__name__)
                raise
            finally:
                atomic_json(self.log, state)
            if single:
                return

    def release(self):
        from .capture import checksums

        state = load(self.log)
        require(state["plan"] == digest(self.plan), "Changed controls plan")
        data = []
        for a in state["attempts"]:
            if a["status"] != "ok":
                continue
            folder = self.local / a["id"]
            require(a["digests"] == checksums(folder), "Private control evidence changed")
            sample = self.read_trial(folder, a["slot"])
            require(sample["build"] == state["build"], "Mismatched control build")
            # No machine names, timestamps, PIDs, arguments or file paths.
            if self.phase == "exports":
                sample["attempts"] = sum(row["slot"] == a["slot"] for row in state["attempts"])
            data.append(encode(sample))
        require(len(data) == load(self.plan)["sessions"], "Incomplete control collection")
        return "".join(data).encode("utf-8")
