"""Self-contained HTML report of a run: timeline, metrics, triage, LLM review, proposals.

Everything shown comes from the scanned repository or from model output, so every value
is HTML-escaped. The page has no external assets or scripts and opens from disk.
"""

from __future__ import annotations

import difflib
import json
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .snyk import SanitizerProposal

if TYPE_CHECKING:
    from .config import HarnessConfig
    from .loop import Evaluation, LoopResult
    from .models import ProposalRecord, ValidationReport


CSS = """
:root{--bg:#f6f6f4;--surface:#fcfcfb;--ink:#1d1d1b;--ink-2:#55554f;--muted:#8a8a82;--line:#e3e2dc;
--s1:#2a78d6;--s2:#eb6834;--good:#0f7b3a;--good-bg:#e5f4ea;--bad:#b42318;--bad-bg:#fbe9e7;--warn:#8a5a00;
--warn-bg:#fdf3dc;--info-bg:#eaf1fb;--code:#f1f0ec;--add:#e3f4e6;--del:#fbe7e5}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#121211;--surface:#1a1a19;--ink:#f0efec;
--ink-2:#c3c2b7;--muted:#8d8c84;--line:#2e2e2b;--s1:#3987e5;--s2:#d95926;--good:#5cc584;--good-bg:#14301f;
--bad:#f08a80;--bad-bg:#3a1714;--warn:#e7b54a;--warn-bg:#33270c;--info-bg:#142336;--code:#232321;--add:#16301c;
--del:#3a1a17}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}h1{font-size:22px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 10px}h3{font-size:14px;margin:0}.sub{color:var(--ink-2)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile .v{font-size:22px;font-weight:600;overflow-wrap:anywhere}.tile .k{color:var(--muted);font-size:12px;text-transform:uppercase;
letter-spacing:.04em}.tile .d{color:var(--ink-2);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:500}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}td code{white-space:nowrap}td{min-width:64px}td.why{min-width:300px}.wrap{overflow-x:auto}
code,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace}p code,h3 code,li code,summary code{overflow-wrap:anywhere}pre{background:var(--code);padding:10px;
border-radius:8px;overflow-x:auto;margin:6px 0;white-space:pre}
.b{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;white-space:nowrap}
.tp,.accept{background:var(--bad-bg);color:var(--bad)}.fp{background:var(--good-bg);color:var(--good)}
.review,.warn{background:var(--warn-bg);color:var(--warn)}.info{background:var(--info-bg);color:var(--s1)}
.ok{background:var(--good-bg);color:var(--good)}.no{background:var(--bad-bg);color:var(--bad)}
.acc{background:var(--good-bg);color:var(--good)}.rej{background:var(--bad-bg);color:var(--bad)}
.tl{list-style:none;padding:0;margin:0}.tl li{display:grid;grid-template-columns:56px 44px 92px 1fr;gap:8px;
padding:5px 0;border-bottom:1px solid var(--line)}.tl .t{color:var(--muted);font-variant-numeric:tabular-nums}
.tl li.lv-accept .m{color:var(--good);font-weight:600}.tl li.lv-reject .m{color:var(--ink-2)}
.tl li.lv-warn .m{color:var(--warn)}details>summary{cursor:pointer;color:var(--ink-2)}
.diff .a{background:var(--add);display:block}.diff .d{background:var(--del);display:block}
.diff .h{color:var(--muted);display:block}.checks{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:760px){.grid2{grid-template-columns:1fr}
.tl li{grid-template-columns:48px 1fr}.tl .it,.tl .ph{display:none}}
svg text{fill:var(--ink-2);font-size:11px}.bar{display:inline-block;width:90px;height:8px;border-radius:4px;
background:var(--line);vertical-align:middle;overflow:hidden}.bar i{display:block;height:100%;background:var(--s1);
border-radius:4px}.legend{display:flex;gap:16px;font-size:12px;color:var(--ink-2)}
.legend i{display:inline-block;width:14px;height:3px;border-radius:2px;vertical-align:middle;margin-right:6px}
"""

_CLS_LABEL = {"tp": "true positive", "fp": "false positive", "review": "review"}


def _e(v: object) -> str:
    return escape(str(v), quote=True)


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _mmss(t: float) -> str:
    m, s = divmod(int(t), 60)
    return f"{m}:{s:02d}"


def _short(rule_id: str) -> str:
    return rule_id.rsplit(".", 1)[-1] if not rule_id.startswith("ouroborosast.") else rule_id


def _thresholds(cfg: HarnessConfig) -> dict[str, float]:
    try:
        doc = json.loads((cfg.policy_dir / "data.json").read_text())
        t: dict[str, float] = dict(doc["ouroborosast"]["defaults"])
    except (OSError, KeyError, ValueError):
        t = {}
    for k in ("fp_rate_max", "fn_rate_max"):
        v = getattr(cfg, k)
        if v is not None:
            t[k] = v
    return t


# ---- chart --------------------------------------------------------------------------


def _rate_chart(evs: list[Evaluation], th: dict[str, float]) -> str:
    w, h, pl, pr, pt, pb = 640, 220, 44, 88, 12, 28
    n = len(evs)
    xs = [pl + (i * (w - pl - pr) / max(1, n - 1) if n > 1 else (w - pl - pr) / 2) for i in range(n)]

    def y(v: float) -> float:
        return pt + (1 - v) * (h - pt - pb)

    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="FP and FN rate by iteration">']
    for v in (0, 0.25, 0.5, 0.75, 1.0):
        parts.append(
            f'<line x1="{pl}" x2="{w - pr}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="var(--line)" stroke-width="1"/>'
            f'<text x="{pl - 6}" y="{y(v) + 4:.1f}" text-anchor="end">{_pct(v)}</text>'
        )
    for i, x in enumerate(xs):
        parts.append(f'<text x="{x:.1f}" y="{h - 8}" text-anchor="middle">iter {i}</text>')
    thr = th.get("fp_rate_max")
    if thr is not None and thr == th.get("fn_rate_max"):
        parts.append(
            f'<line x1="{pl}" x2="{w - pr}" y1="{y(thr):.1f}" y2="{y(thr):.1f}" stroke="var(--muted)" '
            f'stroke-dasharray="4 4" stroke-width="1"/><text x="{w - pr + 6}" y="{y(thr) + 4:.1f}">'
            f"target {_pct(thr)}</text>"
        )
    fp_label_y = -100.0
    for key, color, label in (("fp_rate", "var(--s1)", "FP rate"), ("fn_rate", "var(--s2)", "FN rate")):
        vals = [float(getattr(e.metrics, key)) for e in evs]
        pts = " ".join(f"{x:.1f},{y(v):.1f}" for x, v in zip(xs, vals, strict=True))
        if n > 1:
            parts.append(
                f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round"/>'
            )
        for i, (x, v) in enumerate(zip(xs, vals, strict=True)):
            parts.append(
                f'<circle cx="{x:.1f}" cy="{y(v):.1f}" r="4.5" fill="{color}" stroke="var(--surface)" stroke-width="2">'
                f"<title>{label}, iteration {i}: {_pct(v)}</title></circle>"
                f'<circle cx="{x:.1f}" cy="{y(v):.1f}" r="12" fill="transparent">'
                f"<title>{label}, iteration {i}: {_pct(v)}</title></circle>"
            )
        ly = y(vals[-1]) + 4
        if key == "fn_rate" and abs(ly - fp_label_y) < 14:  # keep end labels from overlapping
            ly = fp_label_y + 14 if ly >= fp_label_y else fp_label_y - 14
        if key == "fp_rate":
            fp_label_y = ly
        parts.append(f'<text x="{xs[-1] + 10:.1f}" y="{ly:.1f}">{label} {_pct(vals[-1])}</text>')
    parts.append("</svg>")
    legend = (
        '<div class="legend"><span><i style="background:var(--s1)"></i>FP rate (share of findings that are noise)'
        '</span><span><i style="background:var(--s2)"></i>FN rate (confirmed vulns the engine misses)</span></div>'
    )
    return legend + "".join(parts)


# ---- sections ------------------------------------------------------------------------


def _tiles(result: LoopResult, th: dict[str, float]) -> str:
    evs = result.evaluations
    if not evs:
        return ""
    a, b = evs[0].metrics, evs[-1].metrics
    acc = [p for p in result.proposals if p.accepted]
    tiles = [
        ("Stop reason", result.stop_reason.replace("_", " "), f"after {len(evs)} evaluation(s)"),
        (
            "FP rate",
            f"{_pct(a.fp_rate)} → {_pct(b.fp_rate)}",
            f"target ≤ {_pct(th.get('fp_rate_max', 0))} · {_pct(b.fp_rate_effective)} after suppressions",
        ),
        ("FN rate", f"{_pct(a.fn_rate)} → {_pct(b.fn_rate)}", f"target ≤ {_pct(th.get('fn_rate_max', 0))}"),
        ("Rules tuned", str(sum(p.kind == "tune" for p in acc)), "narrowed to drop FPs"),
        ("Rules added", str(sum(p.kind == "new_rule" for p in acc)), "to close FNs"),
        ("Rejected", str(len(result.proposals) - len(acc)), "by validation, judge or OPA"),
        ("LLM calls", str(result.usage.get("calls", 0)), f"+{result.usage.get('cache_hits', 0)} cached"),
        ("Est. cost", f"${result.usage.get('estimated_cost_usd', 0):.2f}", "list-price equivalent"),
    ]
    return (
        '<div class="tiles">'
        + "".join(
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div><div class="d">{_e(d)}</div></div>'
            for k, v, d in tiles
        )
        + "</div>"
    )


def _metrics_table(evs: list[Evaluation]) -> str:
    head = "".join(
        f'<th class="n">{h}</th>'
        for h in (
            "Findings",
            "TP",
            "FP",
            "Suppressed",
            "Review",
            "LLM-confirmed",
            "FN",
            "FP rate",
            "FP after supp.",
            "FN rate",
            "Tuned",
            "Added",
        )
    )
    rows = "".join(
        f"<tr><td>{m.iteration}</td><td class=n>{m.opengrep_findings}</td><td class=n>{m.true_positives}</td>"
        f"<td class=n>{m.false_positives}</td><td class=n>{m.suppressed}</td><td class=n>{m.review}</td>"
        f"<td class=n>{m.llm_confirmed}</td><td class=n>{m.false_negatives}</td><td class=n>{_pct(m.fp_rate)}</td>"
        f"<td class=n>{_pct(m.fp_rate_effective)}</td><td class=n>{_pct(m.fn_rate)}</td>"
        f"<td class=n>{m.rules_tuned}</td><td class=n>{m.rules_added}</td></tr>"
        for m in (e.metrics for e in evs)
    )
    return f'<div class="wrap"><table><tr><th>Iter</th>{head}</tr>{rows}</table></div>'


def _timeline(result: LoopResult) -> str:
    items = "".join(
        f'<li class="lv-{_e(ev.level)}"><span class="t">{_mmss(ev.t)}</span>'
        f'<span class="it">{"" if ev.iteration is None else "it " + str(ev.iteration)}</span>'
        f'<span class="ph"><span class="b info">{_e(ev.phase)}</span></span><span class="m">{_e(ev.message)}</span></li>'
        for ev in result.events
    )
    return f'<div class="card"><ul class="tl">{items or "<li>No events recorded.</li>"}</ul></div>'


def _triage_tables(evs: list[Evaluation]) -> str:
    out = []
    for idx, ev in enumerate(evs):
        rows = []
        for f in sorted(ev.findings, key=lambda f: (f.path, f.start_line)):
            t = ev.triage.get(f.key)
            cls = t.classification if t else "tp"
            label = "suppressed" if t and t.suppressed_by else _CLS_LABEL[cls]
            rows.append(
                f'<tr><td><span class="b {cls}">{label}</span></td><td><code>{_e(_short(f.rule_id))}</code></td>'
                f"<td><code>{_e(f.location)}</code></td><td class=n>{t.confidence:.2f}</td>"
                f"<td><details><summary>{_e((t.rationale if t else '')[:110])}…</summary>"
                f"<p>{_e(t.rationale if t else '')}</p><p class=sub>verdict {_e(t.verdict if t else '-')}"
                f"{', reason ' + _e(t.fp_reason) if t and t.fp_reason else ''}</p>"
                f"<pre>{_e(f.snippet[:1200])}</pre></details></td></tr>"
                if t
                else f"<tr><td></td><td>{_e(f.rule_id)}</td><td>{_e(f.location)}</td><td></td><td></td></tr>"
            )
        open_attr = " open" if idx == len(evs) - 1 else ""
        out.append(
            f"<details class=card{open_attr}><summary><b>Iteration {ev.iteration}</b>: {len(ev.findings)} findings, "
            f"{ev.metrics.true_positives} TP / {ev.metrics.false_positives} FP / {ev.metrics.review} review</summary>"
            '<div class="wrap"><table><tr><th>Verdict</th><th>Rule</th><th>Location</th><th class=n>Conf.</th>'
            f"<th>Rationale</th></tr>{''.join(rows)}</table></div></details>"
        )
    return "".join(out)


def _candidates(result: LoopResult) -> str:
    rows = []
    for c in sorted(result.candidates, key=lambda c: (not c.confirmed, bool(c.covered_by), c.finding.path)):
        if not c.confirmed:
            status = '<span class="b review">not confirmed</span>'
        elif c.covered_by:
            status = '<span class="b ok">covered by OpenGrep</span>'
        else:
            status = '<span class="b no">missed (FN)</span>'
        why = c.verified.rationale if c.verified else "below confidence floor; not verified"
        rows.append(
            f"<tr><td>{status}</td><td><code>{_e(c.finding.location)}</code>"
            f"{'<br><span class=sub>+' + str(len(c.locations) - 1) + ' more location(s)</span>' if len(c.locations) > 1 else ''}</td>"
            f"<td>{_e(', '.join(sorted(set(c.finding.cwe) | ({c.verified.cwe} if c.verified and c.verified.cwe else set()))))}</td>"
            f"<td><details><summary>{_e(c.title)}</summary><p>{_e(c.description)}</p>"
            f"<p class=sub>verification: {_e(why)}</p></details></td><td class=n>{c.confidence:.2f}</td></tr>"
        )
    return (
        '<div class="card wrap"><table><tr><th>Status</th><th>Location</th><th>CWE</th><th>Finding</th>'
        f"<th class=n>Conf.</th></tr>{''.join(rows) or '<tr><td colspan=5>No candidates.</td></tr>'}</table></div>"
    )


def _diff(before: str | None, after: str | None) -> str:
    if not after:
        return ""
    lines = difflib.unified_diff((before or "").splitlines(), after.splitlines(), "current", "proposed", lineterm="")
    body = []
    for ln in lines:
        if ln.startswith(("@@", "---", "+++")):
            body.append(f'<span class="h">{_e(ln)}</span>')
        elif ln.startswith("+"):
            body.append(f'<span class="a">{_e(ln)}</span>')
        elif ln.startswith("-"):
            body.append(f'<span class="d">{_e(ln)}</span>')
        else:
            body.append(_e(ln) + "\n")
    return f'<pre class="diff">{"".join(body)}</pre>'


def _checks(v: ValidationReport | None, kind: str) -> str:
    if v is None:
        return ""
    items: list[tuple[str, bool | None]] = [("schema", v.schema_valid), ("engine accepts it", v.opengrep_valid)]
    if kind == "tune":
        items.append(("upstream tests", None if v.upstream_tests is None else v.upstream_tests.passed))
    items.append(("proposal tests", None if v.proposal_tests is None else v.proposal_tests.passed))
    if kind == "tune":
        items += [
            (f"{len(v.fps_removed)} FP removed", bool(v.fps_removed)),
            (f"{len(v.tps_lost)} TP lost", not v.tps_lost),
        ]
    else:
        items.append(("fires on target FN", v.targeted_hit))
    items.append((f"{v.new_findings_fp} new FP", v.new_findings_fp == 0))
    chips = "".join(
        f'<span class="b {"info" if ok is None else "ok" if ok else "no"}">{"n/a" if ok is None else "✓" if ok else "✗"} '
        f"{_e(label)}</span>"
        for label, ok in items
    )
    errs = "".join(f"<pre>{_e(e[:800])}</pre>" for e in v.schema_errors[:3])
    return f'<div class="checks">{chips}</div>{errs}'


def _proposal(p: ProposalRecord) -> str:
    badge = '<span class="b acc">ACCEPTED</span>' if p.accepted else '<span class="b rej">rejected</span>'
    kind = "Tune" if p.kind == "tune" else "New rule"
    if p.engine != "opengrep":
        kind = f"CodeQL {kind.lower()}"
    j = p.judge
    judge = ""
    if j is not None and j.rationale != "skipped":
        concerns = "".join(f"<li>{_e(c)}</li>" for c in j.concerns)
        judge = (
            f"<div><h3>Judge</h3><p><span class='b {'ok' if j.decision == 'approve' else 'no'}'>{_e(j.decision)}</span> "
            f"posture <b>{_e(j.posture_impact)}</b> · overfitting <b>{_e(j.overfitting_risk)}</b> · generalises "
            f"<b>{'yes' if j.generalizes else 'no'}</b></p><p>{_e(j.rationale)}</p>"
            f"{'<ul>' + concerns + '</ul>' if concerns else ''}</div>"
        )
    elif j is not None:
        judge = "<div><h3>Judge</h3><p class=sub>Not consulted: deterministic validation failed first.</p></div>"
    reasons = "".join(f"<li>{_e(r)}</li>" for r in (p.decision.reasons if p.decision else []))
    opa = (
        f"<div><h3>OPA decision</h3><p><span class='b {'ok' if p.accepted else 'no'}'>"
        f"{'allow' if p.accepted else 'deny'}</span></p>{'<ul>' + reasons + '</ul>' if reasons else ''}</div>"
    )
    targets = ", ".join(f"<code>{_e(t)}</code>" for t in p.targets[:12])
    tests = (
        f"<details><summary>Proposed test file</summary><pre>{_e(p.test_code)}</pre></details>" if p.test_code else ""
    )
    reasoning = (
        f"<details><summary>Proposer reasoning</summary><p>{_e(p.reasoning)}</p></details>" if p.reasoning else ""
    )
    return (
        f'<div class="card"><h3>{badge} {kind}: <code>{_e(p.rule_id or p.target)}</code> '
        f'<span class="sub">· iteration {p.iteration} · target {_e(p.target)}</span></h3>'
        f"<p>{_e(p.summary)}</p>{'<p class=sub>Targets: ' + targets + '</p>' if targets else ''}"
        f"{_checks(p.validation, p.kind)}{_diff(p.before_rule, p.after_rule)}{reasoning}{tests}"
        f'<div class="grid2">{judge}{opa}</div></div>'
    )


def _tok(n: object) -> str:
    if n is None:
        return "n/a"  # not recorded (runs from before per-task tracking)
    v = int(n)  # type: ignore[call-overload]
    return f"{v / 1e6:.2f}M" if v >= 1_000_000 else f"{v / 1e3:.1f}k" if v >= 10_000 else f"{v:,}"


_OUTCOME = {
    "auto": ("ok", "auto-approved"),
    "human": ("warn", "needs approver"),
    "defer": ("info", "deferred to tuning"),
    "rule_review": ("review", "rule-tier review"),
    "deny": ("no", "denied"),
    "existing": ("info", "already in ledger"),
    "snyk_ignore": ("warn", "proposed as Snyk ignore"),
}
_HEALTH = {
    "applied": ("ok", "applied"),
    "proposed": ("warn", "awaiting approval"),
    "expired": ("no", "expired"),
    "stale": ("review", "stale"),
    "unused": ("info", "unused"),
}


def _ledger(result: LoopResult) -> str:
    outs = result.suppression_outcomes
    status = result.ledger_status
    if not outs and not status:
        return "<p class=sub>No false positives were offered to the ledger and it holds no entries.</p>"
    counts: dict[str, int] = {}
    for o in outs:
        counts[o.outcome] = counts.get(o.outcome, 0) + 1
    chips = "".join(f'<span class="b {_OUTCOME[k][0]}">{n} {_OUTCOME[k][1]}</span>' for k, n in sorted(counts.items()))
    rows = "".join(
        f'<tr><td><span class="b {_OUTCOME[o.outcome][0]}">{_OUTCOME[o.outcome][1]}</span></td>'
        f"<td><code>{_e(_short(o.rule_id))}</code></td><td><code>{_e(o.location)}</code></td>"
        f"<td class=why>{_e('; '.join(o.reasons))}</td><td><code>{_e(o.entry_id or '')}</code></td></tr>"
        for o in sorted(outs, key=lambda o: (o.outcome, o.rule_id, o.location))
    )
    cand = (
        '<div class="card"><h3>False positives offered to the ledger this run</h3>'
        f'<div class="checks">{chips}</div><div class="wrap"><table><tr><th>Outcome</th><th>Rule</th>'
        f"<th>Location</th><th>Policy reasons</th><th>Entry</th></tr>{rows}</table></div>"
        "<p class=sub>Outcomes come from <code>policy/suppression.rego</code>. Deferred FPs belong to rules that "
        "can still be tuned. Rule-tier review means one rule produces too many FPs to suppress one by one.</p></div>"
        if outs
        else ""
    )
    srows = "".join(
        f'<tr><td><span class="b {_HEALTH[r.health][0]}">{_HEALTH[r.health][1]}</span></td><td><code>{_e(r.id)}</code></td>'
        f"<td><code>{_e(_short(r.rule_id))}</code></td><td><code>{_e(r.path)}:{r.line}</code></td>"
        f"<td>{_e(r.approved_by or '-')}</td><td>{_e(r.expires_at)}</td></tr>"
        for r in status
    )
    ledger = (
        '<div class="card"><h3>Ledger entries against the final scan</h3><div class="wrap"><table><tr><th>State</th>'
        f"<th>Id</th><th>Rule</th><th>Location</th><th>Approved by</th><th>Expires</th></tr>{srows}</table></div>"
        "<p class=sub>Stale entries no longer match any finding: the code changed or the rule stopped firing. "
        "Remove them with <code>ouroborosast suppressions prune --stale</code>.</p></div>"
        if status
        else ""
    )
    return cand + ledger


def _codeql(result: LoopResult, th: dict[str, float]) -> str:
    evs = result.codeql_evaluations
    confirmed = [c for c in result.candidates if c.confirmed]
    groups = (
        ("OpenGrep and CodeQL", sum(bool(c.covered_by and c.covered_by_codeql) for c in confirmed)),
        ("OpenGrep only", sum(bool(c.covered_by and not c.covered_by_codeql) for c in confirmed)),
        ("CodeQL only", sum(bool(c.covered_by_codeql and not c.covered_by) for c in confirmed)),
        ("Neither", sum(not c.covered_by and not c.covered_by_codeql for c in confirmed)),
    )
    rows = "".join(f"<tr><td>{_e(k)}</td><td class=n>{n}</td></tr>" for k, n in groups)
    return (
        f"<p class=sub>Tuned separately from OpenGrep, on its own rates. Stopped: "
        f"<code>{_e(result.engine_stops.get('codeql', result.stop_reason))}</code>. Query changes are listed with the "
        "other rule changes.</p>"
        f'<div class="card">{_rate_chart(evs, th)}{_metrics_table(evs)}</div>'
        '<div class="card"><h3>Who catches the confirmed vulnerabilities</h3><table><tr><th>Reported by</th>'
        f"<th class=n>Confirmed vulns</th></tr>{rows}</table></div>{_triage_tables(evs)}"
    )


def _snyk(result: LoopResult) -> str:
    sn, m = result.snyk, result.snyk_metrics
    if sn is None or m is None:
        return ""
    cov = result.coverage
    tiles = [
        (
            "Open findings",
            str(len(sn.findings)),
            f"{sn.ignored_in_snyk} already ignored in Snyk, {sn.excluded} out of scope",
        ),
        ("Triage", f"{m.true_positives} TP / {m.false_positives} FP", f"{m.review} review, {m.suppressed} suppressed"),
        ("FP rate", _pct(m.fp_rate), f"{_pct(m.fp_rate_effective)} after suppressions"),
        ("FN rate", _pct(m.fn_rate), f"{m.false_negatives} of {m.llm_confirmed} confirmed vulns missed"),
        ("Sanitizers proposed", str(sum(p.accepted for p in result.sanitizers)), f"{len(result.sanitizers)} evaluated"),
    ]
    tile_html = (
        '<div class="tiles">'
        + "".join(
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div><div class="d">{_e(d)}</div></div>'
            for k, v, d in tiles
        )
        + "</div>"
    )
    cov_html = (
        '<div class="card"><h3>Who catches the confirmed vulnerabilities</h3><table><tr><th>Reported by</th>'
        "<th class=n>Confirmed vulns</th></tr>"
        + "".join(
            f"<tr><td>{_e(label)}</td><td class=n>{cov.get(k, 0)}</td></tr>"
            for k, label in (
                ("both", "OpenGrep and Snyk Code"),
                ("opengrep_only", "OpenGrep only (incl. harness-authored rules)"),
                ("snyk_only", "Snyk Code only"),
                ("neither", "Neither"),
            )
        )
        + "</table><p class=sub>Snyk Code takes no custom rules, so the harness closes its gaps with OpenGrep rules.</p></div>"
    )
    rows = []
    for f in sorted(sn.findings, key=lambda f: (f.path, f.start_line)):
        t = sn.triage.get(f.key)
        if t is None:
            continue
        label = "suppressed" if t.suppressed_by else _CLS_LABEL[t.classification]
        rows.append(
            f'<tr><td><span class="b {t.classification}">{label}</span></td><td><code>{_e(f.rule_id.removeprefix("snyk:"))}</code></td>'
            f"<td><code>{_e(f.location)}</code></td><td class=n>{t.confidence:.2f}</td>"
            f"<td><details><summary>{_e(t.rationale[:110])}…</summary><p>{_e(t.rationale)}</p>"
            f"<p class=sub>flow: {_e(' → '.join(f.flow[:12]) or 'n/a')}</p></details></td></tr>"
        )
    table = (
        '<details class="card" open><summary><b>Snyk Code findings and LLM triage</b></summary><div class="wrap"><table>'
        "<tr><th>Verdict</th><th>Rule</th><th>Location</th><th class=n>Conf.</th><th>Rationale</th></tr>"
        f"{''.join(rows) or '<tr><td colspan=5>No open findings.</td></tr>'}</table></div></details>"
    )
    return tile_html + cov_html + table


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEV_CLS = {"critical": "no", "high": "tp", "medium": "review", "low": "info"}


def _sca(result: LoopResult) -> str:
    sca = result.sca
    if sca is None:
        return ""
    if sca.sarif is None:
        return f"<div class=card><p><span class='b warn'>not run</span> {_e(sca.error)}</p></div>"
    c = sca.counts()
    suppressed = set(result.sca_suppressed)
    fixable = sum(1 for i in sca.issues if i.fix)
    pkgs = len({i.package for i in sca.issues})
    tiles = [
        ("Critical", c["critical"], "blocks the gate by default"),
        ("High", c["high"], "reported; limit in gate_max_sca"),
        ("Medium", c["medium"], ""),
        ("Low", c["low"], ""),
        ("Upgrade fix available", fixable, f"of {len(sca.issues)} paths, {pkgs} packages"),
        ("Suppressed by ledger", len(suppressed), ""),
    ]
    tile_html = (
        '<div class="tiles">'
        + "".join(
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{v}</div><div class="d">{_e(d)}</div></div>'
            for k, v, d in tiles
        )
        + "</div>"
    )
    ranked = sorted(sca.issues, key=lambda i: (_SEV_RANK.get(i.severity, 9), -(i.cvss or 0), i.package))
    rows = "".join(
        f'<tr><td><span class="b {_SEV_CLS.get(i.severity, "info")}">{_e(i.severity)}</span>'
        f"{' <span class=sub>(suppressed)</span>' if i.finding_key in suppressed else ''}</td>"
        f"<td><code>{_e(i.package)}</code></td><td>{_e(i.title)}</td><td class=n>{'' if i.cvss is None else f'{i.cvss:.1f}'}</td>"
        f"<td>{_e(', '.join(i.cwe))}</td><td>{_e(i.fix or 'no fix')}</td><td><code>{_e(i.rule_id)}</code></td></tr>"
        for i in ranked[:40]
    )
    more = (
        f"<p class=sub>Showing 40 of {len(ranked)}; the full list is in <code>snyk-sca-results.sarif</code>.</p>"
        if len(ranked) > 40
        else ""
    )
    return (
        tile_html
        + "<div class='card'><p class=sub>Dependency results from <code>snyk test</code>. They are reported and gated, "
        "not triaged or tuned: a vulnerable version is a fact about the manifest, not a code pattern. Suppress an "
        "accepted risk through the ledger.</p><div class='wrap'><table><tr><th>Severity</th><th>Package</th><th>Issue</th>"
        f"<th class=n>CVSS</th><th>CWE</th><th>Fix</th><th>Advisory</th></tr>{rows}</table></div>{more}</div>"
    )


def _sanitizers(result: LoopResult) -> str:
    return _san_intro() + (_san_cards(result.sanitizers) or "<p class=sub>No sanitizer candidates this run.</p>")


def _san_cards(sanitizers: list[SanitizerProposal]) -> str:
    cards = []
    for sp in sanitizers:
        label = "PROPOSED" if sp.scanner == "snyk-code" else "ACCEPTED"
        badge = f'<span class="b acc">{label}</span>' if sp.accepted else '<span class="b rej">rejected</span>'
        no_candidate = sp.fully_qualified_name in ("(none)", "") or not sp.function_name
        shown = [f"No first-party sanitizer found: {sp.reasoning[:500]}"] if no_candidate else sp.decision_reasons
        reasons = "".join(f"<li>{_e(r)}</li>" for r in shown)
        j = sp.judge
        judge = (
            f"<p><b>Judge</b> <span class='b {'ok' if j.decision == 'approve' else 'no'}'>{_e(j.decision)}</span> "
            f"posture <b>{_e(j.posture_impact)}</b> · overfitting <b>{_e(j.overfitting_risk)}</b></p><p>{_e(j.rationale)}</p>"
            if j
            else "<p class=sub>Judge not consulted: deterministic checks failed first.</p>"
        )
        cards.append(
            f'<div class="card"><h3>{badge} <span class="b info">{_e(sp.scanner)}</span> <code>{_e(sp.fully_qualified_name)}</code> '
            f'<span class="sub">· {_e(sp.type)} · rule keys {_e(", ".join(sp.rule_keys) or "-")} · {_e(sp.language)}</span></h3>'
            f"<p>Defined in <code>{_e(sp.defined_in or '-')}</code>; would clear "
            f"{', '.join(f'<code>{_e(x)}</code>' for x in sp.clears_locations) or 'nothing'}</p>"
            f"<details><summary>Proposer reasoning</summary><p>{_e(sp.reasoning)}</p></details>{judge}"
            f"{'<h3>Policy / checks</h3><ul>' + reasons + '</ul>' if reasons else ''}</div>"
        )
    return "".join(cards)


def _san_intro() -> str:
    return (
        "<p class=sub>Candidates come from false positives judged sanitised and from findings already ignored in "
        "Snyk. <b>Snyk Code</b> candidates go to <code>snyk-sanitizers.yaml</code> and are never applied by the "
        "harness (Rule Extensions are Group-wide and immutable once published). <b>OpenGrep</b> candidates become "
        "<code>pattern-sanitizers</code> in the taint rule and pass the normal tune gates first.</p>"
    )


def _sanitizer_checks(result: LoopResult) -> str:
    out = []
    for rec in reversed(result.sanitizer_checks):
        cands = [SanitizerProposal.model_validate(c) for c in rec.get("candidates", [])]
        acc = sum(1 for c in cands if c.accepted)
        groups = "".join(
            f"<tr><td>{_e(g['scanner'])}</td><td><code>{_e(_short(g['rule_id']) if g['scanner'] == 'opengrep' else g['rule_id'])}</code></td>"
            f"<td class=n>{g['findings']}</td></tr>"
            for g in rec.get("groups_searched", [])
        )
        snyk_line = (
            f"Snyk Code: {rec.get('snyk_findings')} open finding(s), {rec.get('snyk_fps')} FP, "
            f"{rec.get('snyk_ignored')} already ignored in Snyk."
            if rec.get("snyk_findings") is not None
            else "Snyk Code not included."
        )
        u = rec.get("usage", {})
        out.append(
            f'<div class="card"><h3>Sanitizer check · {_e(rec.get("at", ""))} · {_e(rec.get("mode", ""))}</h3>'
            f"<p>A separate pass after the tuning run: fresh scans with {_e(', '.join(rec.get('scanners', [])))}, "
            "triage with structured evidence, then the sanitizer search. No independent review, no tuning loop.</p>"
            f"<p>OpenGrep: {rec.get('opengrep_findings')} finding(s), {rec.get('opengrep_fps')} FP, "
            f"{rec.get('opengrep_sanitised_fps')} judged sanitised (only these, on taint rules, can yield a "
            f"<code>pattern-sanitizers</code> candidate). {_e(snyk_line)}</p>"
            f"<p><b>{len(cands)} candidate(s) evaluated, {acc} accepted.</b> "
            f"<span class=sub>{u.get('calls', 0)} LLM calls, ${float(u.get('cost_usd', 0) or 0):.2f}, "
            f"{float(rec.get('duration_s', 0)) / 60:.1f} min.</span></p>"
            + (
                '<div class="wrap"><table><tr><th>Scanner</th><th>Rule group searched</th><th class=n>Findings</th></tr>'
                f"{groups}</table></div>"
                if groups
                else "<p class=sub>No finding group qualified for a sanitizer search: no sanitised false positives "
                "on taint rules and no Snyk false positives or ignores with a data flow.</p>"
            )
            + "</div>"
            + _san_cards(cands)
        )
    return "".join(out)


def _usage_rows(lines: list[tuple[str, dict[str, Any]]], total_cost: float, label: str) -> str:
    head = (
        f"<tr><th>{_e(label)}</th><th class=n>Calls</th><th class=n>Cached</th><th class=n>Input</th>"
        "<th class=n>Cache read</th><th class=n>Cache write</th><th class=n>Output</th><th class=n>Cost</th>"
        "<th class=n>$/call</th><th>Share of cost</th></tr>"
    )
    rows = []
    for name, u in lines:
        calls = int(u.get("calls", 0))
        if "cost_usd" not in u:
            rows.append(
                f"<tr><td><code>{_e(name)}</code></td><td class=n>{calls}</td>"
                + "<td class=n>n/a</td>" * 7
                + "<td class=sub>not recorded</td></tr>"
            )
            continue
        cost = float(u["cost_usd"])
        share = cost / total_cost if total_cost else 0.0
        rows.append(
            f"<tr><td><code>{_e(name)}</code></td><td class=n>{calls}</td><td class=n>{u.get('cache_hits', 0)}</td>"
            f"<td class=n>{_tok(u.get('input_tokens'))}</td><td class=n>{_tok(u.get('cache_read_tokens'))}</td>"
            f"<td class=n>{_tok(u.get('cache_write_tokens'))}</td><td class=n>{_tok(u.get('output_tokens'))}</td>"
            f"<td class=n>${cost:.2f}</td><td class=n>{'$' + format(cost / calls, '.3f') if calls else '-'}</td>"
            f'<td><span class="bar"><i style="width:{share * 100:.1f}%"></i></span> {share * 100:.0f}%</td></tr>'
        )
    return f'<div class="wrap"><table>{head}{"".join(rows)}</table></div>'


def _usage(result: LoopResult) -> str:
    u = result.usage
    total = float(u.get("cost_usd", u.get("estimated_cost_usd", 0)) or 0)
    by_task = u.get("by_task") or {}
    if by_task and not isinstance(next(iter(by_task.values())), dict):  # older runs: call counts only
        by_task = {k: {"calls": v} for k, v in by_task.items()}
    tasks = sorted(by_task.items(), key=lambda kv: -float(kv[1].get("cost_usd", 0)))
    models = sorted((u.get("by_model") or {}).items(), key=lambda kv: -float(kv[1].get("cost_usd", 0)))
    iters = [(f"iteration {d['iteration']}", d) for d in u.get("by_iteration") or []]
    tin = sum(int(u.get(k, 0) or 0) for k in ("input_tokens", "cache_read_tokens", "cache_write_tokens"))
    out_t = int(u.get("output_tokens", 0) or 0)
    calls = int(u.get("calls", 0) or 0)
    fixed = sum(1 for p in result.proposals if p.accepted)
    per_fix = f"${total / fixed:.2f}" if fixed else "-"
    tiles = [
        ("Total cost", f"${total:.2f}", str(u.get("cost_basis", "estimate"))),
        ("Input tokens", _tok(tin), f"{_tok(u.get('cache_read_tokens'))} from prompt cache"),
        ("Output tokens", _tok(out_t), "includes thinking"),
        ("API calls", str(calls), f"+{u.get('cache_hits', 0)} served from harness cache"),
        (
            "Avg per call",
            f"${total / calls:.3f}" if calls else "-",
            f"{_tok(tin // calls if calls else 0)} in / {_tok(out_t // calls if calls else 0)} out",
        ),
        ("Cost per accepted change", per_fix, f"{fixed} accepted · {result.duration_s / 60:.1f} min wall clock"),
    ]
    tile_html = (
        '<div class="tiles">'
        + "".join(
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div><div class="d">{_e(d)}</div></div>'
            for k, v, d in tiles
        )
        + "</div>"
    )
    parts = [tile_html]
    if tasks:
        parts.append(f'<div class="card"><h3>By task</h3>{_usage_rows(tasks, total, "Task")}</div>')
    if models:
        parts.append(f'<div class="card"><h3>By model</h3>{_usage_rows(models, total, "Model")}</div>')
    if iters:
        parts.append(
            f'<div class="card"><h3>By iteration</h3>{_usage_rows(iters, total, "Iteration")}'
            "<p class=sub>Iteration 0 includes the one-time independent LLM review of the codebase.</p></div>"
        )
    return "".join(parts)


def render_html(cfg: HarnessConfig, result: LoopResult) -> str:
    th = _thresholds(cfg)
    st = result.settings or cfg.model_dump(mode="json")
    base = st.get("baseline") or {}
    evs = result.evaluations
    accepted = [p for p in result.proposals if p.accepted]
    rejected = [p for p in result.proposals if not p.accepted]
    chart = f'<div class="card">{_rate_chart(evs, th)}{_metrics_table(evs)}</div>' if evs else ""
    body = f"""
<main>
<h1>OuroborosAST run: {_e(Path(str(st.get("target", cfg.target))).resolve().name)}</h1>
<p class="sub">Started {_e(result.started_at)} · {result.duration_s:.0f}s · backend <code>{_e(st.get("backend"))}</code> ·
worker <code>{_e(st.get("model"))}</code> · judge <code>{_e(st.get("judge_model"))}</code> · baseline
<code>{_e(str(base.get("ref", ""))[:12])}</code> ({_e(", ".join(base.get("paths", [])))}) · N={_e(st.get("max_iterations"))}</p>
{_tiles(result, th)}
<h2>Rates by iteration</h2>{chart}
<h2>What happened</h2>{_timeline(result)}
<h2>Rule changes accepted ({len(accepted)})</h2>{"".join(_proposal(p) for p in accepted) or "<p class=sub>None.</p>"}
{"<h2>CodeQL</h2>" + _codeql(result, th) if result.codeql_evaluations else ""}
{"<h2>Snyk Code</h2>" + _snyk(result) if result.snyk else ""}
{"<h2>Snyk Open Source (SCA)</h2>" + _sca(result) if result.sca else ""}
{"<h2>Sanitizer candidates</h2>" + _sanitizers(result) if result.sanitizers or result.snyk else ""}
{"<h2>Sanitizer check</h2>" + _san_intro() + _sanitizer_checks(result) if result.sanitizer_checks else ""}
<h2>Suppression ledger</h2>{_ledger(result)}
<h2>Proposals rejected ({len(rejected)})</h2>
<details class="card"><summary>Show {len(rejected)} rejected proposal(s) with validation, judge and OPA reasons</summary>
{"".join(_proposal(p) for p in rejected) or "<p class=sub>None.</p>"}</details>
<h2>OpenGrep findings and LLM triage</h2>{_triage_tables(evs)}
<h2>Independent review ({_e("RIFT" if any(c.reviewer == "rift" for c in result.candidates) else "LLM")})</h2>{_candidates(result)}
<h2>Token usage and cost</h2>{_usage(result)}
<p class="sub">Generated by ouroborosast. Content from the scanned repository and model output is shown as data.</p>
</main>"""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>OuroborosAST run</title><style>{CSS}</style></head><body>{body}</body></html>"
    )


def write_html(cfg: HarnessConfig, result: LoopResult, path: Path) -> Path:
    path.write_text(render_html(cfg, result))
    return path
