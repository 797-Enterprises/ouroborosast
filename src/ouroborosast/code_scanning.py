"""Make GitHub code scanning reflect the suppression ledger.

Code scanning does not act on SARIF ``suppressions``: a result marked accepted there still
opens as an alert. So after the gate's SARIF is uploaded, alerts whose result carries a
ledger suppression are dismissed through the API as false positives, with the ledger
entry id in the comment. An alert this module dismissed whose result is no longer
suppressed (the entry expired, was revoked or pruned) is reopened, so the ledger stays
the only place a suppression lives.

Alerts are matched on rule id, path and start line, the same identity the upload uses.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MARK = "OuroborosAST"  # prefix of every dismissal comment this module writes
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')

Loc = tuple[str, str, int]  # rule id, path, start line


def suppressed_locations(sarif_path: Path) -> tuple[dict[Loc, str], set[Loc]]:
    """Results with an accepted suppression (location -> justification), and every result's location."""
    doc = json.loads(sarif_path.read_text())
    suppressed: dict[Loc, str] = {}
    seen: set[Loc] = set()
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            phys = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            loc = (
                str(res.get("ruleId", "")),
                str(phys.get("artifactLocation", {}).get("uri", "")),
                int(phys.get("region", {}).get("startLine", 1)),
            )
            seen.add(loc)
            for s in res.get("suppressions") or []:
                if s.get("status", "accepted") == "accepted":
                    suppressed[loc] = str(s.get("justification", ""))
                    break
    return suppressed, seen


def comment(justification: str) -> str:
    """The dismissal comment: marked as ours, at most 280 characters (the API's limit)."""
    text = f"{MARK} ledger: {' '.join(justification.split())}"
    return text if len(text) <= 280 else text[:279] + "…"


@dataclass
class SyncResult:
    dismissed: list[int] = field(default_factory=list)
    reopened: list[int] = field(default_factory=list)
    unmatched: list[Loc] = field(default_factory=list)  # suppressed results with no open alert yet


class CodeScanning:
    def __init__(self, repo: str, token: str, api_url: str = "https://api.github.com") -> None:
        self.base = f"{api_url.rstrip('/')}/repos/{repo}/code-scanning/alerts"
        self.token = token

    def _request(self, method: str, url: str, body: dict[str, Any] | None = None) -> tuple[Any, str]:
        req = urllib.request.Request(  # noqa: S310 - fixed https API base
            url,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return json.loads(resp.read() or b"null"), resp.headers.get("Link", "")

    def alerts(self, state: str, ref: str | None, tool: str | None) -> Iterator[dict[str, Any]]:
        q = f"?state={state}&per_page=100"
        if ref:
            q += f"&ref={urllib.parse.quote(ref, safe='')}"
        if tool:
            q += f"&tool_name={urllib.parse.quote(tool, safe='')}"
        url: str | None = self.base + q
        while url:
            page, link = self._request("GET", url)
            yield from page or []
            m = _NEXT.search(link)
            url = m.group(1) if m else None

    def update(self, number: int, body: dict[str, Any]) -> None:
        self._request("PATCH", f"{self.base}/{number}", body)


def _loc(alert: dict[str, Any]) -> Loc:
    inst = alert.get("most_recent_instance") or {}
    where = inst.get("location") or {}
    return (str((alert.get("rule") or {}).get("id", "")), str(where.get("path", "")), int(where.get("start_line", 0)))


def sync(
    api: CodeScanning,
    sarif_path: Path,
    ref: str | None,
    tool: str | None = None,
    category: str | None = None,
    dry_run: bool = False,
) -> SyncResult:
    suppressed, seen = suppressed_locations(sarif_path)
    out = SyncResult()

    def ours(a: dict[str, Any]) -> bool:
        got = str((a.get("most_recent_instance") or {}).get("category") or "")
        return category is None or got.rstrip("/") == category.rstrip("/")

    matched: set[Loc] = set()
    for a in api.alerts("open", ref, tool):
        loc = _loc(a)
        if not ours(a) or loc not in suppressed:
            continue
        matched.add(loc)
        out.dismissed.append(int(a["number"]))
        if not dry_run:
            api.update(
                int(a["number"]),
                {
                    "state": "dismissed",
                    "dismissed_reason": "false positive",
                    "dismissed_comment": comment(suppressed[loc]),
                },
            )
    out.unmatched = sorted(set(suppressed) - matched)
    for a in api.alerts("dismissed", ref, tool):
        loc = _loc(a)
        # Reopen only what this module dismissed and what this scan still reports unsuppressed.
        if not ours(a) or not str(a.get("dismissed_comment") or "").startswith(MARK):
            continue
        if loc in seen and loc not in suppressed:
            out.reopened.append(int(a["number"]))
            if not dry_run:
                api.update(int(a["number"]), {"state": "open"})
    log.info("code scanning: %d dismissed, %d reopened", len(out.dismissed), len(out.reopened))
    return out
