"""JSON and Markdown run reports (the Markdown doubles as the GitHub step summary)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .config import HarnessConfig
from .html_report import write_html
from .loop import Evaluation, LoopResult
from .models import ProposalRecord


def write_reports(cfg: HarnessConfig, result: LoopResult) -> tuple[Path, Path]:
    """Write report.json, report.md and report.html; return the JSON and Markdown paths."""
    out = cfg.out_dir
    out.mkdir(parents=True, exist_ok=True)
    doc = {
        "config": {
            "model": cfg.model,
            "judge_model": cfg.judge_model,
            "effort": cfg.effort,
            "max_iterations": cfg.max_iterations,
            "baseline": cfg.baseline.model_dump(),
        },
        "stop_reason": result.stop_reason,
        "stop_detail": result.stop_detail,
        "metrics": [e.metrics.model_dump() for e in result.evaluations],
        "codeql_metrics": [e.metrics.model_dump() for e in result.codeql_evaluations],
        "engine_stops": result.engine_stops,
        "proposals": [p.model_dump(mode="json") for p in result.proposals],
        "false_negatives": [
            {
                "location": c.finding.location,
                "title": c.title,
                "cwe": c.finding.cwe,
                "verification": c.verified.rationale if c.verified else None,
            }
            for c in result.candidates
            if c.confirmed and not c.covered_by
        ],
        "codeql_false_negatives": [
            {"location": c.finding.location, "title": c.title, "cwe": c.finding.cwe}
            for c in result.candidates
            if result.codeql_evaluations and c.confirmed and not c.covered_by_codeql
        ],
        "usage": result.usage,
        "started_at": result.started_at,
        "duration_s": result.duration_s,
        "events": [e.model_dump() for e in result.events],
        "suppression_outcomes": [o.model_dump() for o in result.suppression_outcomes],
        "ledger_status": [r.model_dump() for r in result.ledger_status],
    }
    jpath = out / "report.json"
    jpath.write_text(json.dumps(doc, indent=2, default=str))
    mpath = out / "report.md"
    mpath.write_text(render_markdown(result))
    write_html(cfg, result, out / "report.html")
    (out / "run.json").write_text(result.model_dump_json(indent=1))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(mpath.read_text())
    return jpath, mpath


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def _rates(evs: list[Evaluation]) -> list[str]:
    return [
        "| Iter | Findings | TP | FP | Review | LLM-confirmed | FN | FP rate | FN rate |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        *(
            f"| {m.iteration} | {m.opengrep_findings} | {m.true_positives} | {m.false_positives} | "
            f"{m.review} | {m.llm_confirmed} | {m.false_negatives} | {_pct(m.fp_rate)} | {_pct(m.fn_rate)} |"
            for m in (e.metrics for e in evs)
        ),
    ]


def _kind(p: ProposalRecord) -> str:
    return p.kind if p.engine == "opengrep" else f"{p.kind} (CodeQL)"


def render_markdown(result: LoopResult) -> str:
    evs = result.evaluations
    engines = "OpenGrep and CodeQL" if result.codeql_evaluations else "OpenGrep"
    lines = [f"## OuroborosAST: {engines} tuning run", ""]
    if result.stop_detail and result.stop_reason in ("budget", "api_limit"):
        what = "Anthropic API account limit" if result.stop_reason == "api_limit" else "Spend cap"
        lines += ["> [!WARNING]", f"> **Stopped early. {what}:** {result.stop_detail}", ""]
    elif result.engine_stops.get("codeql") == "error":
        lines += ["> [!WARNING]", f"> {result.stop_detail}", ""]
    if not evs:
        lines += [f"**Stop reason:** `{result.stop_reason}` before any evaluation completed.", ""]
    if evs:
        first, last = evs[0].metrics, evs[-1].metrics
        lines += [
            f"**Stop reason:** `{result.stop_reason}` after {len(evs)} evaluation(s). "
            f"FP rate {_pct(first.fp_rate)} → {_pct(last.fp_rate)}, "
            f"FN rate {_pct(first.fn_rate)} → {_pct(last.fn_rate)}.",
            "",
            *_rates(evs),
        ]
    if cq := result.codeql_evaluations:
        a, b = cq[0].metrics, cq[-1].metrics
        lines += [
            "",
            f"**CodeQL:** `{result.engine_stops.get('codeql', result.stop_reason)}` after {len(cq)} evaluation(s). "
            f"FP rate {_pct(a.fp_rate)} → {_pct(b.fp_rate)}, FN rate {_pct(a.fn_rate)} → {_pct(b.fn_rate)}.",
            "",
            *_rates(cq),
        ]
    if evs and evs[-1].metrics.logic_flaws:
        lines += [
            "",
            f"{evs[-1].metrics.logic_flaws} confirmed authorization/logic flaw(s) (IDOR, missing access checks) "
            "are left out of the FN rate: no pattern rule can express them. They are in `candidates.json`.",
        ]
    accepted = [p for p in result.proposals if p.accepted]
    rejected = [p for p in result.proposals if not p.accepted]
    lines += ["", f"### Rule changes accepted ({len(accepted)})", ""]
    for p in accepted:
        fps = len(p.validation.fps_removed) if p.validation else 0
        what = f"removes {fps} FP" if p.kind == "tune" else "closes FN"
        lines.append(f"- **{_kind(p)}** `{p.rule_id}` ({what}): {p.summary}")
    if not accepted:
        lines.append("_None._")
    lines += ["", f"### Proposals rejected ({len(rejected)})", ""]
    for p in rejected:
        reasons = "; ".join(p.decision.reasons) if p.decision else "no decision"
        lines.append(f"- **{_kind(p)}** `{p.target}`: {reasons}")
    if not rejected:
        lines.append("_None._")
    if result.sca is not None:
        if result.sca.sarif is None:
            lines += ["", f"**Snyk Open Source:** not run ({result.sca.error})"]
        else:
            sev = result.sca.counts()
            fix = sum(1 for i in result.sca.issues if i.fix)
            lines += [
                "",
                f"**Snyk Open Source:** {len(result.sca.issues)} vulnerable dependency paths: "
                f"{sev['critical']} critical, {sev['high']} high, {sev['medium']} medium, {sev['low']} low; "
                f"{fix} with an upgrade fix.",
            ]
    outs = result.suppression_outcomes
    if outs:
        lines += ["", "### Suppression ledger", ""]
        for kind, label in (
            ("auto", "auto-approved"),
            ("human", "awaiting a named approver"),
            ("defer", "deferred to tuning"),
            ("rule_review", "sent to rule-tier review"),
            ("snyk_ignore", "proposed as Snyk Code ignores (`snyk-ignores.yaml`)"),
        ):
            hits = [o for o in outs if o.outcome == kind]
            if hits:
                lines.append(f"- **{label}** ({len(hits)}): " + ", ".join(f"`{o.location}`" for o in hits[:10]))
        lines.append("")
        lines.append("Approve proposed entries with `ouroborosast suppressions approve <id> --by <name>`.")
    logic_ids = {int(str(c).upper().removeprefix("CWE-")) for c in (result.settings.get("logic_flaw_cwes") or [])}
    missed = [c for c in result.candidates if c.confirmed and not c.covered_by]
    fns = [c for c in missed if not c.is_logic_flaw(logic_ids)]
    lines += ["", f"### Remaining false negatives ({len(fns)})", ""]
    for c in fns:
        lines.append(f"- `{c.finding.location}` {c.cwe}: {c.title}")
    if not fns:
        lines.append("_None._")
    if result.codeql_evaluations:
        gaps = [
            c for c in result.candidates
            if c.confirmed and not c.covered_by_codeql and not c.is_logic_flaw(logic_ids)
        ]  # fmt: skip
        lines += ["", f"### Remaining false negatives, CodeQL ({len(gaps)})", ""]
        lines += [f"- `{c.finding.location}` {c.cwe}: {c.title}" for c in gaps] or ["_None._"]
    logic = [c for c in missed if c.is_logic_flaw(logic_ids)]
    if logic:
        lines += ["", f"### Authorization/logic flaws, not rule-addressable ({len(logic)})", ""]
        for c in logic:
            lines.append(f"- `{c.finding.location}` {c.cwe}: {c.title}")
    u = result.usage
    lines += [
        "",
        f"<sub>LLM calls: {u.get('calls')} (+{u.get('cache_hits')} cached), tokens in/out "
        f"{sum(int(u.get(k, 0) or 0) for k in ('input_tokens', 'cache_read_tokens', 'cache_write_tokens')):,}/"
        f"{int(u.get('output_tokens', 0) or 0):,}, est. ${u.get('estimated_cost_usd')} "
        f"({u.get('cost_basis', 'estimate')})</sub>",
        "",
    ]
    return "\n".join(lines)
