"""Match LLM-scanner findings to OpenGrep findings to identify false negatives."""

from __future__ import annotations

import re

from .models import Candidate, Finding, Span

# Weakness families: a match on any member counts as the same issue class.
_FAMILIES: list[set[int]] = [
    {79, 80, 83, 116},  # XSS / output encoding
    {89, 943, 74, 564},  # SQL / NoSQL / generic injection
    {77, 78, 88},  # command injection
    {94, 95, 1336, 917},  # code / template / expression injection
    {22, 23, 35, 73, 29},  # path traversal (incl. zip slip)
    {1321, 915, 471},  # prototype pollution / mass assignment
    {798, 259, 321, 547},  # hard-coded credentials / secrets
    {601},  # open redirect
    {1333, 400, 185, 730},  # ReDoS / resource exhaustion
    {352},  # CSRF
    {614, 1004, 1275, 522, 384, 613},  # cookie / session handling
    {918},  # SSRF
    {502},  # deserialisation
    {327, 328, 326, 330, 338},  # weak crypto / randomness
    {611, 776},  # XXE
    {200, 209, 532},  # information exposure
]


def cwe_num(cwe: str | None) -> int | None:
    if not cwe:
        return None
    m = re.search(r"CWE-(\d+)", cwe, re.IGNORECASE)
    return int(m.group(1)) if m else None


def family(cwe: str | None) -> str:
    n = cwe_num(cwe)
    if n is None:
        return "unknown"
    for fam in _FAMILIES:
        if n in fam:
            return f"F{min(fam)}"
    return f"CWE-{n}"


def _related(rule_cwes: list[str], cand_cwes: set[str]) -> bool:
    """Unknown CWE on either side defers to location alone."""
    if not rule_cwes or not cand_cwes:
        return True
    fams = {family(c) for c in cand_cwes}
    return any(family(x) in fams for x in rule_cwes)


def _overlaps(f: Finding, c: Finding, tol: int) -> bool:
    return f.path == c.path and f.start_line - tol <= c.end_line and c.start_line <= f.end_line + tol


def covering(cand: Candidate, findings: list[Finding], tolerance: int) -> list[str]:
    """Keys of the scanner findings that report the same issue as an LLM candidate."""
    # The scanner and the verifier may label the same issue differently; either counts.
    cwes = set(cand.finding.cwe)
    if cand.verified and cand.verified.cwe:
        cwes.add(cand.verified.cwe)
    spans = cand.locations or [
        Span(path=cand.finding.path, start_line=cand.finding.start_line, end_line=cand.finding.end_line)
    ]
    return [f.key for f in findings if any(_overlaps_span(f, s, tolerance) for s in spans) and _related(f.cwe, cwes)]


def _overlaps_span(f: Finding, s: Span, tol: int) -> bool:
    return f.path == s.path and f.start_line - tol <= s.end_line and s.start_line <= f.end_line + tol


def match(candidates: list[Candidate], findings: list[Finding], tolerance: int) -> None:
    """Populate ``Candidate.covered_by`` (OpenGrep) in place."""
    for cand in candidates:
        cand.covered_by = covering(cand, findings, tolerance)


def match_codeql(candidates: list[Candidate], findings: list[Finding], tolerance: int) -> None:
    """Populate ``Candidate.covered_by_codeql`` in place."""
    for cand in candidates:
        cand.covered_by_codeql = covering(cand, findings, tolerance)


def match_snyk(candidates: list[Candidate], findings: list[Finding], tolerance: int) -> None:
    """Populate ``Candidate.covered_by_snyk`` in place."""
    for cand in candidates:
        cand.covered_by_snyk = covering(cand, findings, tolerance)
