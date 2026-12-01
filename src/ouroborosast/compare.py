"""Compare two runs that differ in their independent review (e.g. raw LLM vs Snyk RIFT).

Inputs are two saved ``run.json`` files. Confirmed findings from each review are matched
across runs when they share a weakness family and any cited location overlaps. The
output answers: what each reviewer found, how much survived LLM verification, how much
they agree, and how the choice of baseline changes the measured scanner gaps and the FN
rules the harness writes.
"""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from pathlib import Path

from pydantic import BaseModel

from .html_report import CSS
from .loop import LoopResult
from .matching import family
from .models import Candidate, Span


class Side(BaseModel):
    label: str
    reviewer: str
    reported: int
    verified_tp: int
    verified_review: int
    verified_fp: int
    multi_location: int
    severity: dict[str, int]
    families: dict[str, int]
    og_fn_rate_first: float
    og_fn_rate_last: float
    og_fp_rate_last: float
    snyk_fn_rate: float | None
    coverage: dict[str, int]
    rules_added: list[str]
    rules_tuned: list[str]
    cost_usd: float
    calls: int
    duration_s: float


class Comparison(BaseModel):
    a: Side
    b: Side
    both: list[tuple[str, str]]  # (a title, b title), strict matching
    only_a: list[str]
    only_b: list[str]
    both_loose: int = 0  # matched on location alone
    only_a_loose: int = 0
    only_b_loose: int = 0


def _spans(c: Candidate) -> list[Span]:
    return c.locations or [Span(path=c.finding.path, start_line=c.finding.start_line, end_line=c.finding.end_line)]


def _fams(c: Candidate) -> set[str]:
    cwes = set(c.finding.cwe) | ({c.verified.cwe} if c.verified and c.verified.cwe else set())
    return {family(x) for x in cwes} or {"unknown"}


def same_issue(x: Candidate, y: Candidate, tol: int = 5, strict: bool = True) -> bool:
    """strict: a cited location overlaps AND the weakness family agrees. Loose: location only
    (reviewers often pick different CWEs for the same flaw, e.g. CWE-916 vs CWE-328)."""
    fx, fy = _fams(x), _fams(y)
    related = (not strict) or "unknown" in fx or "unknown" in fy or bool(fx & fy)
    near = any(
        s.path == t.path and s.start_line - tol <= t.end_line and t.start_line <= s.end_line + tol
        for s in _spans(x)
        for t in _spans(y)
    )
    return related and near


def _side(label: str, r: LoopResult) -> Side:
    cands = r.candidates
    conf = [c for c in cands if c.confirmed]
    ev0, evn = r.evaluations[0].metrics, r.evaluations[-1].metrics
    return Side(
        label=label,
        reviewer=cands[0].reviewer if cands else "?",
        reported=len(cands),
        verified_tp=len(conf),
        verified_review=sum(1 for c in cands if c.verified and c.verified.classification == "review"),
        verified_fp=sum(1 for c in cands if c.verified and c.verified.classification == "fp"),
        multi_location=sum(1 for c in cands if len({s.path for s in _spans(c)}) > 1),
        severity=dict(Counter(c.finding.severity for c in conf)),
        families=dict(Counter(sorted(_fams(c))[0] for c in conf).most_common(12)),
        og_fn_rate_first=ev0.fn_rate,
        og_fn_rate_last=evn.fn_rate,
        og_fp_rate_last=evn.fp_rate,
        snyk_fn_rate=r.snyk_metrics.fn_rate if r.snyk_metrics else None,
        coverage=r.coverage,
        rules_added=[p.rule_id or p.target for p in r.proposals if p.accepted and p.kind == "new_rule"],
        rules_tuned=[p.rule_id or p.target for p in r.proposals if p.accepted and p.kind == "tune"],
        cost_usd=float(r.usage.get("cost_usd", r.usage.get("estimated_cost_usd", 0)) or 0),
        calls=int(r.usage.get("calls", 0) or 0),
        duration_s=r.duration_s,
    )


def compare(a_path: Path, b_path: Path, a_label: str = "A", b_label: str = "B") -> Comparison:
    ra = LoopResult.model_validate_json(a_path.read_text())
    rb = LoopResult.model_validate_json(b_path.read_text())
    ca = [c for c in ra.candidates if c.confirmed]
    cb = [c for c in rb.candidates if c.confirmed]
    both: list[tuple[str, str]] = []
    matched_b: set[int] = set()
    only_a: list[str] = []
    for x in ca:
        hit = next((j for j, y in enumerate(cb) if j not in matched_b and same_issue(x, y)), None)
        if hit is None:
            only_a.append(f"{x.title} ({x.finding.location})")
        else:
            matched_b.add(hit)
            both.append((x.title, cb[hit].title))
    only_b = [f"{y.title} ({y.finding.location})" for j, y in enumerate(cb) if j not in matched_b]
    loose_b: set[int] = set()
    loose_both = 0
    for x in ca:
        hit = next((j for j, y in enumerate(cb) if j not in loose_b and same_issue(x, y, strict=False)), None)
        if hit is not None:
            loose_b.add(hit)
            loose_both += 1
    return Comparison(
        a=_side(a_label, ra), b=_side(b_label, rb), both=both, only_a=only_a, only_b=only_b,
        both_loose=loose_both, only_a_loose=len(ca) - loose_both, only_b_loose=len(cb) - loose_both,
    )  # fmt: skip


def _e(v: object) -> str:
    return escape(str(v), quote=True)


def _pct(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.0f}%"


def render(cmp: Comparison, title: str) -> str:
    a, b = cmp.a, cmp.b
    rows = [
        ("Findings reported", a.reported, b.reported),
        ("Confirmed by LLM verification", a.verified_tp, b.verified_tp),
        ("Held for review by verification", a.verified_review, b.verified_review),
        ("Rejected by verification (reviewer FP)", a.verified_fp, b.verified_fp),
        ("Findings spanning more than one file", a.multi_location, b.multi_location),
        ("OpenGrep FN rate, iteration 0", _pct(a.og_fn_rate_first), _pct(b.og_fn_rate_first)),
        ("OpenGrep FN rate, final", _pct(a.og_fn_rate_last), _pct(b.og_fn_rate_last)),
        ("OpenGrep FP rate, final", _pct(a.og_fp_rate_last), _pct(b.og_fp_rate_last)),
        ("Snyk Code FN rate", _pct(a.snyk_fn_rate), _pct(b.snyk_fn_rate)),
        ("FN rules added", len(a.rules_added), len(b.rules_added)),
        ("Rules tuned", len(a.rules_tuned), len(b.rules_tuned)),
        ("LLM calls", a.calls, b.calls),
        ("Cost (list-price equivalent)", f"${a.cost_usd:.2f}", f"${b.cost_usd:.2f}"),
        ("Wall clock", f"{a.duration_s / 60:.1f} min", f"{b.duration_s / 60:.1f} min"),
    ]
    table = "".join(f"<tr><td>{_e(k)}</td><td class=n>{_e(x)}</td><td class=n>{_e(y)}</td></tr>" for k, x, y in rows)
    total = len(cmp.both) + len(cmp.only_a) + len(cmp.only_b)
    loose_total = cmp.both_loose + cmp.only_a_loose + cmp.only_b_loose
    tiles = [
        ("Confirmed issues, union", f"{loose_total} to {total}", "location-only vs strict matching"),
        ("Found by both", f"{len(cmp.both)} to {cmp.both_loose}", "strict vs location-only"),
        (f"Only {a.label}", f"{cmp.only_a_loose} to {len(cmp.only_a)}", "location-only vs strict"),
        (f"Only {b.label}", f"{cmp.only_b_loose} to {len(cmp.only_b)}", "location-only vs strict"),
    ]
    tile_html = (
        '<div class="tiles">'
        + "".join(
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div><div class="d">{_e(d)}</div></div>'
            for k, v, d in tiles
        )
        + "</div>"
    )

    def fam_table(s: Side) -> str:
        return "".join(f"<tr><td>{_e(k)}</td><td class=n>{v}</td></tr>" for k, v in s.families.items())

    def lst(items: list[str]) -> str:
        return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else "<p class=sub>None.</p>"

    body = f"""<main>
<h1>{_e(title)}</h1>
<p class="sub">{_e(a.label)}: independent review by <b>{_e(a.reviewer)}</b> · {_e(b.label)}: <b>{_e(b.reviewer)}</b>.
Same target, scanners, models and iteration budget. <b>Strict</b> matching needs an overlapping cited location (±5
lines) and the same weakness family; <b>location-only</b> drops the family check, because reviewers often label the
same flaw with different CWEs. True agreement lies between the two. Lists below use strict matching.</p>
{tile_html}
<h2>Side by side</h2><div class="card wrap"><table><tr><th></th><th class=n>{_e(a.label)}</th><th class=n>{_e(b.label)}</th></tr>{table}</table></div>
<h2>Weakness families of confirmed findings</h2>
<div class="grid2"><div class="card"><h3>{_e(a.label)}</h3><table>{fam_table(a)}</table></div>
<div class="card"><h3>{_e(b.label)}</h3><table>{fam_table(b)}</table></div></div>
<h2>Found only by {_e(a.label)} ({len(cmp.only_a)})</h2><div class="card">{lst(cmp.only_a)}</div>
<h2>Found only by {_e(b.label)} ({len(cmp.only_b)})</h2><div class="card">{lst(cmp.only_b)}</div>
<h2>Found by both ({len(cmp.both)})</h2><div class="card">{lst([f"{x}  ⟷  {y}" for x, y in cmp.both])}</div>
<h2>FN rules each baseline produced</h2>
<div class="grid2"><div class="card"><h3>{_e(a.label)}</h3>{lst(a.rules_added)}</div><div class="card"><h3>{_e(b.label)}</h3>{lst(b.rules_added)}</div></div>
<p class="sub">Both reviews are model-derived and both are LLM-verified; neither is ground truth.</p>
</main>"""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Review comparison</title><style>{CSS}</style></head><body>{body}</body></html>"
    )


def write(cmp: Comparison, out_dir: Path, title: str) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    j = out_dir / "compare.json"
    j.write_text(json.dumps(cmp.model_dump(), indent=2))
    h = out_dir / "compare.html"
    h.write_text(render(cmp, title))
    return j, h
