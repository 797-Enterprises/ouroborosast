"""Rules catalog: every rule, sanitizer and ledger entry the harness maintains, as HTML + Markdown.

The run report (``html_report``) explains one run. This page answers a different question,
the one a reviewer of a tune PR asks: what does the ruleset look like now, and what did
this run add or change? Change status comes from ``git status`` of the rules directory, so
it is exact in CI (the checkout is clean before the run) and needs no run state. When a
run's ``report.json`` is given, accepted changes also carry the judge's rationale and the
validation numbers that let them through.

Every value shown comes from rule files or model output, so all of it is HTML-escaped.
"""

from __future__ import annotations

import json
import logging
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .codeql import QUERY_SUFFIX, CodeQL, CodeQLError, QuerySet, QueryValidator
from .config import HarnessConfig
from .html_report import CSS, _diff, _e
from .opengrep import OpenGrep
from .rules import RULE_SUFFIXES, Ruleset, dump_rule
from .suppressions import Ledger

log = logging.getLogger(__name__)

Change = str  # "new" | "modified" | "unchanged" | "unknown"


class RuleCard(BaseModel):
    qid: str
    origin: str  # "custom" | "override"
    file: str
    change: Change
    severity: str = ""
    message: str = ""
    cwes: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    mode: str = "search"
    yaml: str = ""
    baseline_yaml: str | None = None
    test_file: str | None = None
    test_code: str | None = None
    test_passed: bool | None = None
    test_errors: list[str] = Field(default_factory=list)
    sanitizers: list[str] = Field(default_factory=list)  # pattern-sanitizers as YAML snippets
    added_sanitizers: list[str] = Field(default_factory=list)  # ...that the upstream rule lacks
    why: str = ""  # accepted proposal: summary + judge rationale, from the run report
    judge: dict[str, Any] | None = None
    fps_removed: int | None = None
    tps_lost: int | None = None


class SnykProposalRow(BaseModel):
    function_name: str
    fully_qualified_name: str
    defined_in: str
    type: str
    rule_keys: list[str]
    clears: int
    status: str
    change: Change
    rationale: str = ""


class LedgerRow(BaseModel):
    id: str
    rule_id: str
    location: str
    status: str
    expires_at: str
    expired: bool
    approved_by: str
    justification: str
    change: Change


class Catalog(BaseModel):
    target: str
    rules_dir: str
    generated_at: str
    git_head: str = ""
    baseline_ref: str = ""
    rules: list[RuleCard] = Field(default_factory=list)
    snyk: list[SnykProposalRow] = Field(default_factory=list)
    ledger: list[LedgerRow] = Field(default_factory=list)
    run_stop_reason: str = ""
    usage: dict[str, Any] = Field(default_factory=dict)  # the tune run's token and cost totals

    def by(self, origin: str) -> list[RuleCard]:
        return [r for r in self.rules if r.origin == origin]

    def changed(self) -> list[RuleCard]:
        return [r for r in self.rules if r.change in ("new", "modified")]


# ---- collection ------------------------------------------------------------------------


def _git(cwd: Path, *args: str) -> str | None:
    try:
        cmd = ["git", "-C", str(cwd), *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)  # noqa: S603
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def git_changes(rules_dir: Path) -> dict[Path, Change] | None:
    """Uncommitted changes under ``rules_dir`` (resolved paths), or None outside a git repo."""
    root = _git(rules_dir, "rev-parse", "--show-toplevel")
    if root is None:
        return None
    out = _git(rules_dir, "status", "--porcelain=v1", "--untracked-files=all", "--", ".") or ""
    top = Path(root.strip())
    changes: dict[Path, Change] = {}
    for line in out.splitlines():
        code, rel = line[:2], line[3:].split(" -> ")[-1].strip('"')
        changes[(top / rel).resolve()] = "new" if code in ("??", "A ", "AM") else "modified"
    return changes


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def _status(path: Path, changes: dict[Path, Change] | None) -> Change:
    if changes is None:
        return "unknown"
    return changes.get(path.resolve(), "unchanged")


def _sanitizer_snippets(rule: dict[str, Any]) -> list[str]:
    return [yaml.safe_dump(s, sort_keys=False, width=100).strip() for s in rule.get("pattern-sanitizers", []) or []]


def _cwes(rule: dict[str, Any]) -> list[str]:
    cwe = (rule.get("metadata") or {}).get("cwe") or []
    return [str(c) for c in (cwe if isinstance(cwe, list) else [cwe])]


def _accepted_by_rule(run_report: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Map rule id (and qualified id) -> the last accepted proposal for it."""
    out: dict[str, dict[str, Any]] = {}
    for p in (run_report or {}).get("proposals", []) or []:
        if not p.get("accepted"):
            continue
        keys = {str(k) for k in (p.get("rule_id"), p.get("target")) if k}
        try:
            after = yaml.safe_load(p.get("after_rule") or "")
            rules = after.get("rules") if isinstance(after, dict) else None  # a CodeQL query is not YAML
            keys |= {str(r["id"]) for r in rules or [] if isinstance(r, dict) and "id" in r}
        except yaml.YAMLError:
            pass
        for k in keys:
            out[k] = p
    return out


def _queries(cfg: HarnessConfig, run_tests: bool) -> tuple[QuerySet, QueryValidator | None]:
    """The harness's CodeQL queries, and a test runner when the CLI may be used.

    Listing them must not need CodeQL, so without it diffs against the original are left out.
    """
    if not cfg.codeql_rules_dir.is_dir():
        return QuerySet(rules_dir=cfg.codeql_rules_dir), None
    cli = CodeQL(
        cfg.codeql_bin, cfg.codeql_language, cfg.codeql_suite, cfg.codeql_license, cfg.codeql_timeout_s,
        cfg.codeql_threads, cfg.codeql_ram_mb,
    )  # fmt: skip
    baseline: list[Path] = []
    usable = False
    try:
        cli.check_license()
        baseline = cli.baseline_queries()
        usable = True
    except CodeQLError as e:
        log.warning("CodeQL queries listed without tests or diffs: %s", e)
    qs = QuerySet.load_queries(cfg.codeql_rules_dir, cfg.codeql_language, baseline, keep_orphans=True)
    val = QueryValidator(cli, cfg.target, Path(), cfg.work_dir / "codeql", cfg.exclude)
    return qs, val if usable and run_tests else None


def collect(cfg: HarnessConfig, run_report: dict[str, Any] | None = None, run_tests: bool = True) -> Catalog:
    rules_dir = cfg.rules_dir
    rs = Ruleset.load(rules_dir, cfg.rule_categories)
    changes = git_changes(rules_dir)
    accepted = _accepted_by_rule(run_report)
    og = OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s) if run_tests else None
    cat = Catalog(
        target=Path(cfg.target).resolve().name,
        rules_dir=_rel(rules_dir, Path(cfg.target)),
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        git_head=(_git(rules_dir, "rev-parse", "--short", "HEAD") or "").strip(),
        baseline_ref=cfg.baseline.ref,
        run_stop_reason=str((run_report or {}).get("stop_reason") or ""),
        usage=dict((run_report or {}).get("usage") or {}),
    )
    queries, tester = _queries(cfg, run_tests)
    for qid, e in [*sorted(rs.entries.items()), *sorted(queries.entries.items())]:
        if e.origin == "baseline":
            continue
        is_query = e.file.suffix == QUERY_SUFFIX
        tests = [
            p for p in sorted(e.file.parent.glob(e.file.stem + ".*")) if p.suffix not in (*RULE_SUFFIXES, QUERY_SUFFIX)
        ]
        sans = _sanitizer_snippets(e.rule)
        base_sans = set(_sanitizer_snippets(e.baseline_rule or {}))
        card = RuleCard(
            qid=qid,
            origin=e.origin,
            file=str(e.file.relative_to(rules_dir)),
            change=_status(e.file, changes),
            severity=str(e.rule.get("severity", "")),
            message=" ".join(str(e.rule.get("message", "")).split()),
            cwes=_cwes(e.rule),
            languages=[str(x) for x in e.rule.get("languages", [])],
            mode=str(e.rule.get("mode", "search")),
            yaml=dump_rule(e.rule),
            baseline_yaml=dump_rule(e.baseline_rule) if e.baseline_rule else None,
            sanitizers=sans,
            added_sanitizers=[s for s in sans if s not in base_sans],
        )
        if tests:
            card.test_file = str(tests[0].relative_to(rules_dir))
            card.test_code = tests[0].read_text(errors="replace")
            res = None
            if is_query and tester is not None:
                res = tester.test(e.rule, card.test_code, tests[0].suffix)
            elif not is_query and og is not None:
                res = og.test(e.file, tests[0])
            if res is not None:
                card.test_passed, card.test_errors = res.passed, res.errors[:5]
        if (p := accepted.get(qid) or accepted.get(e.id)) is not None:
            judge = p.get("judge") or {}
            card.why = " ".join(x for x in (p.get("summary", ""), judge.get("rationale", "")) if x)
            card.judge = (
                {k: judge.get(k) for k in ("decision", "posture_impact", "overfitting_risk")} if judge else None
            )
            v = p.get("validation") or {}
            card.fps_removed, card.tps_lost = len(v.get("fps_removed", [])), len(v.get("tps_lost", []))
        cat.rules.append(card)

    san_file = cfg.sanitizers_path
    san_change = _status(san_file, changes)
    if san_file.is_file():
        for p in (yaml.safe_load(san_file.read_text()) or {}).get("sanitizers", []) or []:
            cat.snyk.append(
                SnykProposalRow(
                    function_name=str(p.get("function_name", "")),
                    fully_qualified_name=str(p.get("fully_qualified_name", "")),
                    defined_in=str(p.get("defined_in", "")),
                    type=str(p.get("type", "")),
                    rule_keys=[str(k) for k in p.get("rule_keys", [])],
                    clears=len(p.get("clears", [])),
                    status=str(p.get("status", "proposed")),
                    change=san_change,
                    rationale=str(p.get("judge_rationale") or p.get("reasoning") or ""),
                )
            )

    led_change = _status(cfg.suppressions_path, changes)
    today = date.today()
    for s in Ledger.load(cfg.suppressions_path).entries.values():
        cat.ledger.append(
            LedgerRow(
                id=s.id,
                rule_id=s.rule_id,
                location=f"{s.path}:{s.line}",
                status=s.status,
                expires_at=s.expires_at,
                expired=s.expired(today),
                approved_by=s.approved_by or "",
                justification=s.justification,
                change=led_change,
            )
        )
    return cat


# ---- rendering -------------------------------------------------------------------------

_CSS = """
a{color:var(--s1)}ul.changed{list-style:none;padding:10px 16px}ul.changed li{padding:5px 0;
border-bottom:1px solid var(--line);overflow-wrap:anywhere}ul.changed li:last-child{border-bottom:0}
"""

_CHANGE_CLS = {"new": "acc", "modified": "review", "unchanged": "info", "unknown": "info"}


def _badge(text: str, cls: str) -> str:
    return f'<span class="b {cls}">{_e(text)}</span>'


def _change(c: Change) -> str:
    return _badge("new in this run" if c == "new" else "changed in this run" if c == "modified" else c, _CHANGE_CLS[c])


def _short(qid: str) -> str:
    if "/" in qid:  # CodeQL ids: js/reflected-xss, ouroborosast/...
        return qid
    return qid.rsplit(".", 1)[-1] if not qid.startswith("ouroborosast.") else qid.removeprefix("ouroborosast.")


def _test_badge(r: RuleCard) -> str:
    if r.test_file is None:
        return _badge("no test", "no")
    if r.test_passed is None:
        return _badge("test not run", "info")
    return _badge("test pass", "ok") if r.test_passed else _badge("test FAIL", "no")


def _rule_card(r: RuleCard) -> str:
    badges = " ".join(
        [_change(r.change), _badge(r.severity, "tp" if r.severity == "ERROR" else "warn"), _test_badge(r)]
        + [_badge(c.split(":")[0], "info") for c in r.cwes[:2]]
        + (
            [_badge(f"+{len(r.added_sanitizers)} sanitizer(s)", "acc")]
            if r.added_sanitizers and r.origin == "override"
            else []
        )
    )
    why = ""
    if r.why:
        j = r.judge or {}
        facts = [f"judge <b>{_e(j.get('decision'))}</b>", f"posture {_e(j.get('posture_impact'))}",
                 f"overfitting {_e(j.get('overfitting_risk'))}"] if j else []  # fmt: skip
        if r.fps_removed is not None:
            facts += [f"{r.fps_removed} FP removed", f"{r.tps_lost} TP lost"]
        why = f'<p>{_e(r.why)}</p><p class="sub">{" · ".join(facts)}</p>'
    san = ""
    if r.added_sanitizers:
        label = "Sanitizers added by tuning" if r.origin == "override" else "Sanitizers"
        san = f"<p><b>{label}</b></p>" + "".join(f"<pre>{_e(s)}</pre>" for s in r.added_sanitizers)
    body = (
        f"<details><summary>Diff against upstream</summary>{_diff(r.baseline_yaml, r.yaml)}</details>"
        if r.origin == "override"
        else f"<details><summary>Rule source</summary><pre>{_e(r.yaml)}</pre></details>"
    )
    test = (
        f"<details><summary>Test file <code>{_e(r.test_file)}</code></summary><pre>{_e(r.test_code)}</pre>"
        + "".join(f'<p class="sub">{_e(err)}</p>' for err in r.test_errors)
        + "</details>"
        if r.test_file
        else ""
    )
    return f"""<div class="card" id="{_e(r.qid)}">
<h3><code>{_e(r.qid)}</code></h3><div class="checks">{badges}</div>
<p>{_e(r.message)}</p>
<p class="sub">{_e(", ".join(r.languages))} · {_e(r.mode)} mode · <code>{_e(r.file)}</code></p>
{why}{san}{body}{test}</div>"""


def _tiles(cat: Catalog) -> str:
    def tile(k: str, v: object, d: str) -> str:
        return (
            f'<div class="card tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div>'
            f'<div class="d">{_e(d)}</div></div>'
        )

    custom, over = cat.by("custom"), cat.by("override")

    def new(rs: list[RuleCard]) -> int:
        return sum(r.change == "new" for r in rs)

    def mod(rs: list[RuleCard]) -> int:
        return sum(r.change in ("new", "modified") for r in rs)

    failing = sum(r.test_passed is False or r.test_file is None for r in cat.rules)
    sans = sum(len(r.added_sanitizers) for r in cat.rules)
    active = sum(x.status == "active" and not x.expired for x in cat.ledger)
    return (
        '<div class="tiles">'
        + "".join(
            [
                tile("Custom rules", len(custom), f"{new(custom)} new in this run"),
                tile("Tuned overrides", len(over), f"{mod(over)} new or changed"),
                tile("OpenGrep sanitizers", sans, f"in {sum(bool(r.added_sanitizers) for r in cat.rules)} rule(s)"),
                tile("Snyk Rule Extensions", len(cat.snyk), "proposed, never auto-applied"),
                tile("Ledger entries", len(cat.ledger), f"{active} active"),
                tile("Rule tests", "all pass" if not failing else f"{failing} failing", f"{len(cat.rules)} rules"),
            ]
            + (
                [
                    tile(
                        "Run cost",
                        f"${float(u.get('cost_usd', u.get('estimated_cost_usd', 0)) or 0):.2f}",
                        f"{_n(u, 'input_tokens', 'cache_read_tokens', 'cache_write_tokens'):,} in / "
                        f"{_n(u, 'output_tokens'):,} out tokens",
                    )
                ]
                if (u := cat.usage).get("calls")
                else []
            )
        )
        + "</div>"
    )


def _snyk_table(cat: Catalog) -> str:
    if not cat.snyk:
        return '<p class="sub">No Snyk Code Rule Extension proposals.</p>'
    rows = "".join(
        f"<tr><td>{_change(p.change)}</td><td><code>{_e(p.fully_qualified_name)}</code>"
        f"<br><span class=sub>{_e(p.defined_in)}</span></td>"
        f"<td>{_e(p.type)}</td><td>{_e(', '.join(p.rule_keys))}</td><td class=n>{p.clears}</td>"
        f"<td>{_badge(p.status, 'warn')}</td><td class=why>{_e(p.rationale)}</td></tr>"
        for p in cat.snyk
    )
    return (
        '<p class="sub">Create these in Snyk as drafts and impact-test them before publishing; '
        "published extensions cannot change their signature.</p>"
        '<div class="card wrap"><table><tr><th>Change</th><th>Function</th><th>Type</th><th>Rules</th>'
        f'<th class="n">Clears</th><th>Status</th><th>Judge</th></tr>{rows}</table></div>'
    )


def _ledger_cls(x: LedgerRow) -> str:
    return "no" if x.expired else "ok" if x.status == "active" else "warn"


def _ledger_table(cat: Catalog) -> str:
    if not cat.ledger:
        return '<p class="sub">The suppression ledger is empty.</p>'
    rows = "".join(
        f"<tr><td><code>{_e(x.id)}</code></td><td><code>{_e(_short(x.rule_id))}</code></td><td><code>{_e(x.location)}</code></td>"
        f"<td>{_badge('expired' if x.expired else x.status, _ledger_cls(x))}</td>"
        f"<td>{_e(x.expires_at)}</td><td>{_e(x.approved_by)}</td><td class=why>{_e(x.justification)}</td></tr>"
        for x in cat.ledger
    )
    return (
        '<div class="card wrap"><table><tr><th>Id</th><th>Rule</th><th>Location</th><th>Status</th><th>Expires</th>'
        f"<th>Approved by</th><th>Justification</th></tr>{rows}</table></div>"
    )


def render_html(cat: Catalog) -> str:
    changed = cat.changed()
    toc = "".join(
        f'<li>{_change(r.change)} <a href="#{_e(r.qid)}"><code>{_e(r.qid)}</code></a> '
        f'<span class="sub">{_e(r.origin)}</span></li>'
        for r in changed
    )
    custom = "".join(_rule_card(r) for r in sorted(cat.by("custom"), key=lambda r: (r.change == "unchanged", r.qid)))
    over = "".join(_rule_card(r) for r in sorted(cat.by("override"), key=lambda r: (r.change == "unchanged", r.qid)))
    head = f"git <code>{_e(cat.git_head)}</code> · " if cat.git_head else ""
    stop = f" · run stopped: <code>{_e(cat.run_stop_reason)}</code>" if cat.run_stop_reason else ""
    body = f"""<main>
<h1>OuroborosAST rules: {_e(cat.target)}</h1>
<p class="sub">{head}baseline <code>{_e(cat.baseline_ref[:12])}</code> · <code>{_e(cat.rules_dir)}</code> ·
generated {_e(cat.generated_at)}{stop}</p>
{_tiles(cat)}
<h2>Changed in this run ({len(changed)})</h2>
{f'<ul class="card changed">{toc}</ul>' if changed else '<p class="sub">No rule files changed.</p>'}
<h2>Custom rules ({len(cat.by("custom"))})</h2>
<p class="sub">Written by the harness for vulnerabilities the scanners missed.
Each fired on its target before acceptance.</p>
{custom or '<p class="sub">None.</p>'}
<h2>Tuned overrides ({len(cat.by("override"))})</h2>
<p class="sub">Upstream rules narrowed to cut false positives. Same id as upstream; the diff is the whole change.</p>
{over or '<p class="sub">None.</p>'}
<h2>Snyk Code Rule Extension proposals ({len(cat.snyk)})</h2>{_snyk_table(cat)}
<h2>Suppression ledger ({len(cat.ledger)})</h2>{_ledger_table(cat)}
<p class="sub">Generated by ouroborosast rules-report. Rule text and model output are shown as data.</p>
</main>"""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>OuroborosAST rules</title><style>{CSS}{_CSS}</style></head><body>{body}</body></html>"
    )


def render_markdown(cat: Catalog) -> str:
    """Compact summary for GITHUB_STEP_SUMMARY: changed rules first, then the counts."""
    lines = [f"## OuroborosAST rules: {cat.target}", ""]
    custom, over = cat.by("custom"), cat.by("override")
    lines.append(
        f"**{len(custom)}** custom rules · **{len(over)}** tuned overrides · "
        f"**{sum(len(r.added_sanitizers) for r in cat.rules)}** OpenGrep sanitizers · "
        f"**{len(cat.snyk)}** Snyk Rule Extension proposals · **{len(cat.ledger)}** ledger entries"
    )
    lines.append("")
    changed = cat.changed()
    if changed:
        lines += ["| Change | Rule | Kind | Severity | Test | Why |", "|---|---|---|---|---|---|"]
        for r in changed:
            test = (
                "none"
                if r.test_file is None
                else "n/a"
                if r.test_passed is None
                else "pass"
                if r.test_passed
                else "FAIL"
            )
            why = (r.why[:160] + "…") if len(r.why) > 160 else r.why
            lines.append(
                f"| {r.change} | `{r.qid}` | {r.origin} | {r.severity} | {test} | {why.replace('|', '/') or ' '} |"
            )
    else:
        lines.append("No rule files changed in this run.")
    if any(p.change in ("new", "modified") for p in cat.snyk):
        lines += [
            "",
            "Snyk Code Rule Extension proposals: " + ", ".join(f"`{p.fully_qualified_name}`" for p in cat.snyk),
        ]
    lines += _usage_markdown(cat.usage)
    lines += ["", "Full catalog with diffs and tests: the `rules.html` file in the run artifact."]
    return "\n".join(lines) + "\n"


def _n(u: dict[str, Any], *keys: str) -> int:
    return sum(int(u.get(k, 0) or 0) for k in keys)


def _usage_markdown(u: dict[str, Any]) -> list[str]:
    """Token and cost section of the step summary; empty when the run recorded no usage."""
    if not u or not u.get("calls"):
        return []
    total = float(u.get("cost_usd", u.get("estimated_cost_usd", 0)) or 0)
    calls = _n(u, "calls")
    lines = [
        "",
        "### Token usage and cost",
        "",
        f"**${total:.2f}** estimated · **{calls}** API calls (+{_n(u, 'cache_hits')} from harness cache) · "
        f"**{_n(u, 'input_tokens', 'cache_read_tokens', 'cache_write_tokens'):,}** input tokens "
        f"({_n(u, 'cache_read_tokens'):,} from prompt cache) · **{_n(u, 'output_tokens'):,}** output tokens",
        "",
        f"<sub>{u.get('cost_basis', 'estimate')}</sub>",
    ]
    groups: list[tuple[str, list[tuple[str, dict[str, Any]]]]] = [
        ("Model", sorted((u.get("by_model") or {}).items(), key=lambda kv: -float(kv[1].get("cost_usd", 0) or 0))),
        ("Iteration", [(f"iteration {d.get('iteration')}", d) for d in u.get("by_iteration") or []]),
        ("Task", sorted((u.get("by_task") or {}).items(), key=lambda kv: -float(kv[1].get("cost_usd", 0) or 0))),
    ]
    for label, rows in groups:
        rows = [(k, v) for k, v in rows if isinstance(v, dict) and "cost_usd" in v and v.get("calls")]
        if not rows:
            continue
        lines += [
            "",
            f"| {label} | Calls | Input | Output | Cost | Share |",
            "|---|--:|--:|--:|--:|--:|",
        ]
        for name, v in rows:
            cost = float(v.get("cost_usd", 0) or 0)
            share = f"{cost / total * 100:.0f}%" if total else "-"
            lines.append(
                f"| `{name}` | {_n(v, 'calls')} | {_n(v, 'input_tokens', 'cache_read_tokens', 'cache_write_tokens'):,} "
                f"| {_n(v, 'output_tokens'):,} | ${cost:.2f} | {share} |"
            )
    return lines


def write(cfg: HarnessConfig, out_dir: Path, run_report: Path | None = None, run_tests: bool = True) -> Catalog:
    report = json.loads(run_report.read_text()) if run_report and run_report.is_file() else None
    cat = collect(cfg, report, run_tests=run_tests)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "rules.html").write_text(render_html(cat))
    (out_dir / "rules.md").write_text(render_markdown(cat))
    (out_dir / "rules.json").write_text(cat.model_dump_json(indent=2))
    return cat
