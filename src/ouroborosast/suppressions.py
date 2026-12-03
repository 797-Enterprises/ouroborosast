"""Suppression ledger: durable, reviewable decisions for false positives no rule can fix.

The ledger is a YAML file kept beside the rules (``<rules_dir>/suppressions.yaml``), so
every change to it goes through the same PR review as rule changes. Each entry:

* is keyed by a fingerprint of rule + path + matched code (see ``sarif.fingerprint``),
  so it survives line moves and stops matching when the code changes;
* carries its evidence (triage verdict, confidence, rationale) and who approved it;
* expires, after which the finding is triaged again.

Only ``active`` entries suppress anything. ``proposed`` entries wait for a human
(``ouroborosast suppressions approve``). Which outcome a new candidate gets is decided by
``policy/suppression.rego``, not here.
"""

from __future__ import annotations

import hashlib
from datetime import date, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from .models import Finding, ProposalRecord, TriageRecord
    from .policy import PolicyEngine

Status = Literal["active", "proposed"]
Health = Literal["applied", "proposed", "expired", "stale", "unused"]
Outcome = Literal["auto", "human", "defer", "rule_review", "deny", "existing", "snyk_ignore"]

HEADER = (
    "# Suppression ledger, managed by ouroborosast. Review changes like any rule change.\n"
    "# Only `status: active` entries suppress. Approve proposed ones with\n"
    "#   ouroborosast suppressions approve <id> --by <name>\n"
)


class Suppression(BaseModel):
    id: str
    rule_id: str
    fingerprint: str
    path: str
    line: int  # where it was last seen; informational only
    snippet: str = ""
    status: Status
    justification: str
    fp_reason: str | None = None
    confidence: float = 0.0
    approved_by: str | None = None  # "policy:auto" or a person
    created_at: str
    expires_at: str
    evidence: str = ""  # where the decision came from (run, triage model)

    def expired(self, today: date) -> bool:
        return date.fromisoformat(self.expires_at) < today


class SuppressionOutcome(BaseModel):
    """What happened to one candidate false positive at the end of a run."""

    finding_key: str
    rule_id: str
    location: str
    outcome: Outcome
    reasons: list[str] = Field(default_factory=list)
    entry_id: str | None = None


class LedgerEntryStatus(BaseModel):
    id: str
    rule_id: str
    path: str
    line: int
    status: Status
    health: Health
    approved_by: str | None
    expires_at: str


def entry_id(fp: str) -> str:
    return "sup-" + hashlib.sha256(fp.encode()).hexdigest()[:10]


class Ledger:
    def __init__(self, path: Path, entries: list[Suppression] | None = None) -> None:
        self.path = path
        self.entries: dict[str, Suppression] = {e.fingerprint: e for e in entries or []}

    @classmethod
    def load(cls, path: Path) -> Ledger:
        if not path.is_file():
            return cls(path)
        doc = yaml.safe_load(path.read_text()) or {}
        return cls(path, [Suppression.model_validate(e) for e in doc.get("suppressions", []) or []])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rows = [e.model_dump() for e in sorted(self.entries.values(), key=lambda e: (e.rule_id, e.path, e.line))]
        self.path.write_text(HEADER + yaml.safe_dump({"suppressions": rows}, sort_keys=False, width=100))

    def by_id(self, sid: str) -> Suppression | None:
        return next((e for e in self.entries.values() if e.id == sid), None)

    def applicable(self, findings: list[Finding], today: date) -> dict[str, Suppression]:
        """finding key -> active, unexpired entry that covers it."""
        out: dict[str, Suppression] = {}
        for f in findings:
            e = self.entries.get(f.fingerprint)
            if e is not None and e.status == "active" and not e.expired(today) and e.rule_id == f.rule_id:
                out[f.key] = e
        return out

    def health(self, findings: list[Finding], today: date) -> list[LedgerEntryStatus]:
        seen = {f.fingerprint for f in findings}
        rows = []
        for e in self.entries.values():
            if e.fingerprint not in seen:
                h: Health = "stale"  # code changed, fixed, or rule no longer matches
            elif e.expired(today):
                h = "expired"
            elif e.status == "proposed":
                h = "proposed"
            else:
                h = "applied"
            rows.append(
                LedgerEntryStatus(
                    id=e.id, rule_id=e.rule_id, path=e.path, line=e.line, status=e.status,
                    health=h, approved_by=e.approved_by, expires_at=e.expires_at,
                )
            )  # fmt: skip
        return sorted(rows, key=lambda r: (r.health, r.rule_id, r.path))

    def touch(self, findings: list[Finding]) -> None:
        """Refresh last-seen line numbers for entries that still match."""
        by_fp = {f.fingerprint: f for f in findings}
        for e in self.entries.values():
            f = by_fp.get(e.fingerprint)
            if f is not None:
                e.line = f.start_line


def tune_status(rule_id: str, proposals: list[ProposalRecord], max_attempts: int) -> str:
    """Whether tuning this rule is still worth trying, derived from the run's proposals.

    ``untunable``: the proposer said the FPs can't be removed without losing TPs.
    ``exhausted``: tuning was rejected ``max_attempts`` times.
    ``open``: no attempt yet, or attempts remain. Suppression is deferred in that case.
    """
    if rule_id.startswith("snyk:"):
        return "untunable"  # Snyk Code takes no custom rules
    mine = [p for p in proposals if p.kind == "tune" and p.target == rule_id]
    if any(p.decision and any(r.startswith("proposer: not tunable") for r in p.decision.reasons) for p in mine):
        return "untunable"
    if sum(1 for p in mine if not p.accepted) >= max_attempts:
        return "exhausted"
    return "open"


def propose(
    ledger: Ledger,
    policy: PolicyEngine,
    findings: list[Finding],
    triage: dict[str, TriageRecord],
    proposals: list[ProposalRecord],
    max_attempts: int,
    today: date,
    evidence: str,
    sanitizer_pending: set[str] | None = None,
) -> list[SuppressionOutcome]:
    """Turn the remaining false positives into ledger entries, as the policy decides."""
    fps = [f for f in findings if (t := triage.get(f.key)) is not None and t.classification == "fp"]
    per_rule: dict[str, int] = {}
    for f in fps:
        per_rule[f.rule_id] = per_rule.get(f.rule_id, 0) + 1

    outcomes: list[SuppressionOutcome] = []
    records: list[dict[str, Any]] = []
    for f in fps:
        if f.fingerprint in ledger.entries:
            e = ledger.entries[f.fingerprint]
            if e.status == "proposed" or not e.expired(today):
                outcomes.append(
                    SuppressionOutcome(
                        finding_key=f.key, rule_id=f.rule_id, location=f.location, outcome="existing", entry_id=e.id
                    )
                )
                continue
        t = triage[f.key]
        records.append(
            {
                "key": f.key,
                "classification": t.classification,
                "confidence": t.confidence,
                "severity": f.severity,
                "cwe": f.cwe + ([t.cwe] if t.cwe else []),
                "tune_status": tune_status(f.rule_id, proposals, max_attempts),
                "rule_fp_count": per_rule[f.rule_id],
                "fix_pending": "sanitizer" if f.fingerprint in (sanitizer_pending or set()) else "",
                "evidence_level": t.evidence_level,
            }
        )
    decisions = policy.suppressions(records) if records else {}
    by_key = {f.key: f for f in fps}
    for r in records:
        d = decisions.get(r["key"], {"outcome": "deny", "reasons": ["policy: no decision"], "ttl_days": 0})
        f = by_key[r["key"]]
        t = triage[f.key]
        out = SuppressionOutcome(
            finding_key=f.key, rule_id=f.rule_id, location=f.location, outcome=d["outcome"], reasons=d["reasons"]
        )
        if d["outcome"] in ("auto", "human"):
            e = Suppression(
                id=entry_id(f.fingerprint),
                rule_id=f.rule_id,
                fingerprint=f.fingerprint,
                path=f.path,
                line=f.start_line,
                snippet=" ".join(f.snippet.split())[:200],
                status="active" if d["outcome"] == "auto" else "proposed",
                justification=t.rationale,
                fp_reason=t.fp_reason,
                confidence=t.confidence,
                approved_by="policy:auto" if d["outcome"] == "auto" else None,
                created_at=today.isoformat(),
                expires_at=(today + timedelta(days=int(d["ttl_days"]))).isoformat(),
                evidence=evidence,
            )
            ledger.entries[f.fingerprint] = e
            out.entry_id = e.id
        outcomes.append(out)
    return outcomes


def approve(ledger: Ledger, sid: str, by: str, today: date, ttl_days: int) -> Suppression:
    e = ledger.by_id(sid)
    if e is None:
        raise KeyError(sid)
    e.status = "active"
    e.approved_by = by
    e.expires_at = (today + timedelta(days=ttl_days)).isoformat()
    return e


def prune(ledger: Ledger, findings: list[Finding] | None, today: date) -> list[Suppression]:
    """Drop expired entries, and stale ones when a current scan is supplied."""
    seen = {f.fingerprint for f in findings} if findings is not None else None
    dropped = [
        e for e in ledger.entries.values() if e.expired(today) or (seen is not None and e.fingerprint not in seen)
    ]
    for e in dropped:
        del ledger.entries[e.fingerprint]
    return dropped
