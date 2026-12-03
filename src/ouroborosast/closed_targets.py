"""Targets earlier runs gave up on, so later runs do not pay to rediscover that.

Within a run a tuning or authoring target is closed when the proposer says it cannot be
done (not tunable, not feasible) or when its attempts run out (``Harness.closed``). Only
the first kind is carried across runs in this file: a proposer's judgement that the
evidence admits no rule. Attempts that ran out on judge or validation rejections are not
a dead end, since a later run often gets a proposal through, so they stay in-run only. It lives beside the rules
(``<rules_dir>/closed-targets.yaml``) and arrives in the same PR, so a reviewer sees
what the harness stopped trying.

Each entry is tied to a digest of the evidence: for a noisy rule, the fingerprints of its
false positives; for a missed weakness class, the keys of the confirmed misses. A changed
FP set or a new miss changes the digest and reopens the target. Entries expire after
``ttl_days`` so models and prompts get another try eventually.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import date, timedelta
from pathlib import Path

import yaml
from pydantic import BaseModel

HEADER = (
    "# Targets OuroborosAST stopped trying, managed by ouroborosast. Each entry reopens when its\n"
    "# evidence changes (new false positives or misses) or after it expires. Delete an entry to\n"
    "# make the next run try again.\n"
)


class ClosedTarget(BaseModel):
    target: str  # "tune:<rule id>" or "author:<weakness class>"
    digest: str
    reason: str
    closed_at: str
    expires_at: str


REFUSAL_PREFIXES = ("proposer: not tunable", "author: not feasible")


def is_refusal(reason: str) -> bool:
    return reason.startswith(REFUSAL_PREFIXES)


def digest(parts: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()[:16]


class ClosedTargets:
    def __init__(self, path: Path, entries: dict[str, ClosedTarget] | None = None) -> None:
        self.path = path
        self.entries = entries or {}
        self._dirty = False

    @classmethod
    def load(cls, path: Path) -> ClosedTargets:
        if not path.is_file():
            return cls(path)
        raw = (yaml.safe_load(path.read_text()) or {}).get("closed", []) or []
        entries = {e.target: e for e in (ClosedTarget.model_validate(r) for r in raw)}
        return cls(path, entries)

    def closed(self, target: str, evidence: str, today: date) -> ClosedTarget | None:
        """The live entry for ``target`` if the evidence is unchanged and it has not expired."""
        e = self.entries.get(target)
        if e is None or e.digest != evidence or date.fromisoformat(e.expires_at) < today:
            return None
        return e if is_refusal(e.reason) else None  # entries written before refusal-only memory

    def record(self, target: str, evidence: str, reason: str, today: date, ttl_days: int) -> None:
        current = self.entries.get(target)
        if current is not None and current.digest == evidence and current.reason == reason[:400]:
            return
        self.entries[target] = ClosedTarget(
            target=target,
            digest=evidence,
            reason=" ".join(reason.split())[:400],
            closed_at=today.isoformat(),
            expires_at=(today + timedelta(days=ttl_days)).isoformat(),
        )
        self._dirty = True

    def prune(self, today: date) -> None:
        stale = [
            k for k, e in self.entries.items() if date.fromisoformat(e.expires_at) < today or not is_refusal(e.reason)
        ]
        for k in stale:
            del self.entries[k]
        self._dirty = self._dirty or bool(stale)

    def save(self) -> bool:
        """Write the file if anything changed. Returns whether it wrote."""
        if not self._dirty:
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = [e.model_dump() for e in sorted(self.entries.values(), key=lambda e: e.target)]
        self.path.write_text(HEADER + yaml.safe_dump({"closed": body}, sort_keys=False, width=100))
        self._dirty = False
        return True
