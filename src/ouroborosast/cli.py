"""Command-line entry point: ``ouroborosast``."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape

from .config import HarnessConfig
from .llm import LLM, AnthropicLLM, ClaudeCodeLLM, DryRunLLM
from .opengrep import OpenGrep
from .policy import PolicyEngine
from .rules import Ruleset, fetch_baseline

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)
console = Console(stderr=True)


@app.callback()
def main(
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Target profile TOML (default: ouroborosast.toml).")
    ] = None,
) -> None:
    """LLM-in-the-loop triage and tuning for OpenGrep rules."""
    if config is not None:
        if not config.is_file():
            raise typer.BadParameter(f"config file not found: {config}")
        os.environ["OUROBOROSAST_CONFIG"] = str(config)


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False, rich_tracebacks=True)],
    )
    for noisy in ("httpx", "httpx2", "anthropic"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _config(**overrides: Any) -> HarnessConfig:
    return HarnessConfig(**{k: v for k, v in overrides.items() if v is not None})


def _fetch(cfg: HarnessConfig) -> None:
    """Fetch what tuning is checked against: the pinned rules, and CodeQL's own query tests."""
    if not cfg.fetch_baseline:
        return
    fetch_baseline(cfg.baseline, cfg.baseline_dir)
    if "codeql" in cfg.scanners:
        from .codeql import fetch_upstream_tests

        fetch_upstream_tests(cfg.codeql_tests_ref, cfg.codeql_language, cfg.codeql_tests_dir)


Target = Annotated[Path | None, typer.Option(help="Codebase to scan.")]
Model = Annotated[str | None, typer.Option(help="Model for triage/scan/tune/author (default claude-sonnet-5-5).")]
JudgeModel = Annotated[str | None, typer.Option(help="Model for the independent judge (default claude-opus-5-5).")]
Iterations = Annotated[int | None, typer.Option("--max-iterations", "-n", help="Tuning iterations (N).")]
Verbose = Annotated[bool, typer.Option("--verbose", "-v")]


@app.command("fetch-rules")
def fetch_rules(verbose: Verbose = False) -> None:
    """Fetch the pinned upstream OpenGrep ruleset, and CodeQL's query tests when that scanner is on."""
    _setup_logging(verbose)
    cfg = _config()
    ref = fetch_baseline(cfg.baseline, cfg.baseline_dir)
    _fetch(cfg)
    n = len(Ruleset.load(cfg.rules_dir, cfg.rule_categories).ids)
    console.print(f"baseline {cfg.baseline.repo}@{ref[:12]}: {n} rules")


@app.command()
def run(
    target: Target = None,
    model: Model = None,
    judge_model: JudgeModel = None,
    max_iterations: Iterations = None,
    fp_rate_max: Annotated[float | None, typer.Option(help="Override policy FP-rate threshold.")] = None,
    fn_rate_max: Annotated[float | None, typer.Option(help="Override policy FN-rate threshold.")] = None,
    max_cost_usd: Annotated[float | None, typer.Option(help="Abort when estimated spend reaches this.")] = None,
    fail_on_unconverged: Annotated[bool, typer.Option(help="Exit 2 if rates are still above threshold.")] = False,
    scanners: Annotated[
        list[str] | None, typer.Option("--scanner", help="Repeatable: opengrep (always), codeql, snyk-code, snyk-sca.")
    ] = None,
    backend: Annotated[
        str | None, typer.Option(help="api (Anthropic API key) or claude-code (local Claude Code login).")
    ] = None,
    dry_run: Annotated[
        bool, typer.Option(help="No API calls: run OpenGrep/OPA for real, save prompts, estimate cost.")
    ] = False,
    verbose: Verbose = False,
) -> None:
    """Run the scan → triage → tune → author → judge loop."""
    _setup_logging(verbose)
    cfg = _config(
        target=target,
        model=model,
        judge_model=judge_model,
        max_iterations=max_iterations,
        fp_rate_max=fp_rate_max,
        fn_rate_max=fn_rate_max,
        max_cost_usd=max_cost_usd,
        backend=backend,
        scanners=sorted({"opengrep", *scanners}) if scanners else None,
    )
    from .codeql import CodeQLError
    from .loop import Harness
    from .report import write_reports

    _fetch(cfg)
    overrides = {
        k: v for k, v in {"fp_rate_max": cfg.fp_rate_max, "fn_rate_max": cfg.fn_rate_max}.items() if v is not None
    }
    policy = PolicyEngine(
        cfg.policy_dir,
        cfg.opa_bin,
        overrides=overrides,
        decision_log=cfg.out_dir / "decisions.jsonl",
        snapshot_to=cfg.work_dir / "policy-snapshot",
    )
    prompt_dir = cfg.out_dir / "dry-run-prompts"
    llm: LLM
    if dry_run:
        llm = DryRunLLM(cfg, prompt_dir)
    elif cfg.backend == "claude-code":
        llm = ClaudeCodeLLM(cfg)
    else:
        llm = AnthropicLLM(cfg)
    harness = Harness(cfg, llm, OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s), policy)
    mode = " [DRY RUN: no API calls]" if dry_run else ""
    console.print(
        f"backend={cfg.backend} model={cfg.model} judge={cfg.judge_model} "
        f"target={cfg.target} N={cfg.max_iterations}{mode}"
    )
    try:
        result = asyncio.run(harness.run())
    except CodeQLError as e:
        console.print(f"[red]CodeQL could not start, nothing was run:[/] {escape(str(e))}")
        raise typer.Exit(1) from None
    jpath, mpath = write_reports(cfg, result)
    if dry_run:
        u = llm.usage
        console.print(
            f"[bold]dry run:[/] {u.calls} prompts saved to {prompt_dir}; evaluation phase would cost "
            f"~${u.cost_usd:.2f} (~{u.input_tokens:,} in / ~{u.output_tokens:,} out tokens). "
            "Tuning, authoring and judge calls are not exercised because no verdicts come back."
        )
    else:
        console.print(mpath.read_text())
    console.print(f"reports: {jpath} {mpath} {jpath.with_name('report.html')}  sarif: {result.final_sarif}")
    if fail_on_unconverged and result.stop_reason != "converged":
        raise typer.Exit(2)


sup_app = typer.Typer(no_args_is_help=True, help="Manage the suppression ledger (<rules_dir>/suppressions.yaml).")
app.add_typer(sup_app, name="suppressions")


def _last_run(cfg: HarnessConfig) -> Any:
    from .loop import LoopResult

    run_file = cfg.out_dir / "run.json"
    if not run_file.is_file():
        raise typer.BadParameter(f"no saved run at {run_file}; run `ouroborosast run` first")
    return LoopResult.model_validate_json(run_file.read_text())


@sup_app.command("list")
def sup_list() -> None:
    """Show every ledger entry and whether it still matches the last run's findings."""
    from datetime import date

    from .suppressions import Ledger

    cfg = _config()
    ledger = Ledger.load(cfg.suppressions_path)
    findings = _last_run(cfg).final_findings if (cfg.out_dir / "run.json").is_file() else []
    rows = ledger.health(findings, date.today())
    if not rows:
        console.print(f"ledger {cfg.suppressions_path} is empty")
        return
    for r in rows:
        console.print(
            f"{r.id}  {r.health:<8} {r.status:<8} {r.rule_id.rsplit('.', 1)[-1]:<40} "
            f"{r.path}:{r.line}  by={r.approved_by or '-'}  expires={r.expires_at}"
        )


@sup_app.command("propose")
def sup_propose() -> None:
    """Offer the last run's remaining false positives to the ledger (OPA decides each outcome)."""
    from datetime import date

    from .suppressions import Ledger, propose

    cfg = _config()
    result = _last_run(cfg)
    finals = [evs[-1] for evs in (result.evaluations, result.codeql_evaluations) if evs]
    proposable = [f for ev in finals for f in ev.findings]
    triage = {k: t for ev in finals for k, t in ev.triage.items()}
    ledger = Ledger.load(cfg.suppressions_path)
    policy = PolicyEngine(cfg.policy_dir, cfg.opa_bin, decision_log=cfg.out_dir / "decisions.jsonl")
    outcomes = propose(
        ledger, policy, proposable, triage, result.proposals, cfg.max_attempts_per_target, date.today(),
        evidence=f"run {result.started_at}, triage {result.settings.get('model', cfg.model)}",
    )  # fmt: skip
    ledger.touch(result.final_findings)
    ledger.save()
    result.suppression_outcomes = outcomes
    result.ledger_status = ledger.health(result.final_findings, date.today())
    (cfg.out_dir / "run.json").write_text(result.model_dump_json(indent=1))
    counts: dict[str, int] = {}
    for o in outcomes:
        counts[o.outcome] = counts.get(o.outcome, 0) + 1
    console.print(f"{len(outcomes)} false positive(s): {counts} -> {cfg.suppressions_path}")


@sup_app.command("approve")
def sup_approve(
    ids: Annotated[list[str] | None, typer.Argument(help="Entry ids (sup-...).")] = None,
    by: Annotated[str, typer.Option(help="Name of the approver, recorded in the ledger.")] = "",
    all_proposed: Annotated[bool, typer.Option("--all-proposed", help="Approve every proposed entry.")] = False,
) -> None:
    """Activate proposed entries. Requires a named approver."""
    from datetime import date

    from .suppressions import Ledger, approve

    if not by.strip():
        raise typer.BadParameter("--by is required: suppressions record who approved them")
    cfg = _config()
    ledger = Ledger.load(cfg.suppressions_path)
    targets = list(ids or [])
    if all_proposed:
        targets += [e.id for e in ledger.entries.values() if e.status == "proposed"]
    if not targets:
        raise typer.BadParameter("give entry ids or --all-proposed")
    ttl = int(PolicyEngine(cfg.policy_dir, cfg.opa_bin).threshold("suppression_ttl_days"))
    for sid in dict.fromkeys(targets):
        try:
            e = approve(ledger, sid, by.strip(), date.today(), ttl)
        except KeyError:
            raise typer.BadParameter(f"no ledger entry {sid}") from None
        console.print(f"approved {e.id} ({e.rule_id.rsplit('.', 1)[-1]} {e.path}:{e.line}) until {e.expires_at}")
    ledger.save()


@sup_app.command("prune")
def sup_prune(
    stale: Annotated[bool, typer.Option(help="Also drop entries that no longer match the last run.")] = False,
) -> None:
    """Remove expired entries (and, with --stale, entries whose code changed)."""
    from datetime import date

    from .suppressions import Ledger, prune

    cfg = _config()
    ledger = Ledger.load(cfg.suppressions_path)
    findings = _last_run(cfg).final_findings if stale else None
    dropped = prune(ledger, findings, date.today())
    ledger.save()
    for e in dropped:
        console.print(f"removed {e.id} ({e.rule_id.rsplit('.', 1)[-1]} {e.path}:{e.line})")
    console.print(f"{len(dropped)} removed, {len(ledger.entries)} remain")


@app.command()
def gate(
    target: Target = None,
    scanners: Annotated[
        list[str] | None, typer.Option("--scanner", help="Repeatable: opengrep (always), codeql, snyk-code, snyk-sca.")
    ] = None,
    verbose: Verbose = False,
) -> None:
    """Deterministic CI gate: scan with tuned/custom rules, apply the ledger, OPA decides. No LLM.

    Exit code 0 = pass, 1 = fail. SARIF with ledger suppressions marked is written for upload.
    """
    import os

    from .gate import run_gate

    _setup_logging(verbose)
    cfg = _config(target=target, scanners=sorted({"opengrep", *scanners}) if scanners else None)
    policy = PolicyEngine(cfg.policy_dir, cfg.opa_bin, decision_log=cfg.out_dir / "gate" / "decisions.jsonl")
    res = run_gate(cfg, policy)
    verdict = "[green]PASS[/]" if res.passed else "[red]FAIL[/]"
    console.print(
        f"gate {verdict}: {res.total} findings, {res.suppressed} suppressed by the ledger, unsuppressed {res.counts}"
    )
    if res.sca_counts:
        console.print(
            f"  snyk open source (unsuppressed): {res.sca_counts}, {res.sca_suppressed} suppressed by the ledger"
        )
    for r in res.reasons:
        console.print(f"  [red]deny[/] {r}")
    for w in res.warnings:
        console.print(f"  [yellow]warn[/] {w}")
    for b in res.blocking[:25]:
        console.print(f"  {b}")
    console.print("sarif: " + " ".join(str(p) for p in res.sarif))
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as fh:
            fh.write(f"gate={'pass' if res.passed else 'fail'}\nsarif={res.sarif[0].resolve()}\n")
    if not res.passed:
        raise typer.Exit(1)


@app.command("dismiss-alerts")
def dismiss_alerts(
    sarif: Annotated[Path, typer.Option(help="Gate SARIF with ledger suppressions marked (as uploaded).")],
    category: Annotated[
        str | None, typer.Option(help="Only alerts from this SARIF upload category, e.g. ouroborosast-opengrep.")
    ] = None,
    tool: Annotated[str | None, typer.Option(help="Only alerts from this tool name.")] = None,
    ref: Annotated[str | None, typer.Option(help="Git ref of the analysis (default: $GITHUB_REF).")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="List what would change; change nothing.")] = False,
    verbose: Verbose = False,
) -> None:
    """Dismiss code-scanning alerts the ledger suppresses; reopen ones it no longer does.

    Code scanning ignores SARIF suppressions, so without this an approved ledger entry still
    shows as an open alert. Needs GITHUB_TOKEN (security-events: write) and GITHUB_REPOSITORY.
    """
    import os

    from .code_scanning import CodeScanning, sync

    _setup_logging(verbose)
    token, repo = os.environ.get("GITHUB_TOKEN", ""), os.environ.get("GITHUB_REPOSITORY", "")
    if not token or not repo:
        raise typer.BadParameter("GITHUB_TOKEN and GITHUB_REPOSITORY must be set")
    api = CodeScanning(repo, token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    res = sync(api, sarif, ref or os.environ.get("GITHUB_REF"), tool=tool, category=category, dry_run=dry_run)
    verb = "would dismiss" if dry_run else "dismissed"
    console.print(f"{verb} {len(res.dismissed)} alert(s) {res.dismissed}, reopened {len(res.reopened)} {res.reopened}")
    if res.unmatched:
        console.print(f"{len(res.unmatched)} suppressed result(s) have no open alert (already dismissed or new)")


@app.command("sanitizer-check")
def sanitizer_check_cmd(
    backend: Annotated[str | None, typer.Option(help="api or claude-code.")] = None,
    check_only: Annotated[
        bool,
        typer.Option(
            "--check-only",
            help="Validate and report only. By default accepted candidates are written, as in `run`: "
            "OpenGrep -> rule override, Snyk Code -> snyk-sanitizers.yaml.",
        ),
    ] = False,
    snyk: Annotated[bool, typer.Option(help="Include Snyk Code (scans with the Snyk CLI).")] = True,
    verbose: Verbose = False,
) -> None:
    """Search OpenGrep and Snyk Code findings for sanitizer candidates; attach results to the run report."""
    from .loop import Harness, LoopResult
    from .report import write_reports

    _setup_logging(verbose)
    scanners = ["opengrep", "snyk-code"] if snyk else ["opengrep"]
    cfg = _config(backend=backend, scanners=scanners)
    if cfg.fetch_baseline:
        fetch_baseline(cfg.baseline, cfg.baseline_dir)
    policy = PolicyEngine(
        cfg.policy_dir, cfg.opa_bin, decision_log=cfg.out_dir / "sanitizer-check" / "decisions.jsonl",
        snapshot_to=cfg.work_dir / "policy-snapshot-sanitizer",
    )  # fmt: skip
    llm: LLM = ClaudeCodeLLM(cfg) if cfg.backend == "claude-code" else AnthropicLLM(cfg)
    h = Harness(cfg, llm, OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s), policy)
    h.write_sanitizers = not check_only
    # Keep the run's own iteration artifacts intact: the check writes under out/sanitizer-check.
    check_cfg = cfg.model_copy(update={"work_dir": cfg.work_dir / "sanitizer-check"})
    check_cfg.cache_dir.parent.mkdir(parents=True, exist_ok=True)
    h.cfg = check_cfg
    record = asyncio.run(h.sanitizer_check())
    run_file = cfg.out_dir / "run.json"
    if run_file.is_file():
        result = LoopResult.model_validate_json(run_file.read_text())
    else:  # target never had a saved run: a report built from the check alone
        result = LoopResult(
            evaluations=[], proposals=[], candidates=[], stop_reason="sanitizer-check only", usage=record["usage"],
            started_at=record["at"], settings=cfg.model_dump(mode="json"),
        )  # fmt: skip
    result.sanitizer_checks.append(record)
    write_reports(cfg, result)
    acc = [c for c in record["candidates"] if c["accepted"]]
    console.print(
        f"sanitizer check: {len(record['groups_searched'])} group(s) searched, {len(record['candidates'])} "
        f"candidate(s) evaluated, {len(acc)} accepted -> {cfg.out_dir / 'report.html'}"
    )
    for c in record["candidates"]:
        mark = "ACCEPT" if c["accepted"] else "reject"
        console.print(f"  {mark} {c['scanner']:<9} {c['fully_qualified_name']:<40} {c['rule_id'].rsplit('.', 1)[-1]}")


@app.command("export")
def export_cmd(
    extra: Annotated[list[Path] | None, typer.Option("--extra", help="Additional files to include.")] = None,
    subdir: Annotated[str, typer.Option(help="Subfolder inside the results folder (e.g. for a variant run).")] = "",
) -> None:
    """Copy the last run's SARIF and HTML into <target>/ouroborosast-results/ (excluded from future scans)."""
    import shutil

    cfg = _config()
    dest = cfg.target.resolve() / cfg.export_dir_name / subdir if subdir else cfg.target.resolve() / cfg.export_dir_name
    dest.mkdir(parents=True, exist_ok=True)
    out = cfg.out_dir
    picks = [
        *(out.glob("*.html")),
        *(out.glob("*.sarif")),
        *((out / "gate").glob("*-gated.sarif")),
        *((out / "gate").glob("snyk-sca-results.sarif")),
        *((out / "sanitizer-check").glob("*.html")),
        *(extra or []),
    ]
    copied = []
    for src in picks:
        if src.is_file():
            name = f"gate-{src.name}" if src.parent.name == "gate" else src.name
            shutil.copy2(src, dest / name)
            copied.append(name)
    (dest / "README.md").write_text(
        "# ouroborosast results\n\nGenerated by ouroborosast; safe to delete. This folder is excluded from\n"
        "ouroborosast scans. `report.html` is the run report; `*.sarif` are the triaged scanner results\n"
        "(ledger-approved suppressions carry SARIF `suppressions`).\n"
    )
    console.print(f"exported {len(copied)} file(s) to {dest}: {', '.join(sorted(copied))}")


@app.command("sca")
def sca_cmd(verbose: Verbose = False) -> None:
    """Run Snyk Open Source (`snyk test --sarif-file-output=snyk-sca-results.sarif`) and attach it to the last run."""
    from datetime import date

    from .loop import LoopResult
    from .report import write_reports
    from .snyk import ScaScan, SnykSCA, load_sca
    from .suppressions import Ledger

    _setup_logging(verbose)
    cfg = _config()
    sarif, err = SnykSCA(
        cfg.snyk_bin, cfg.snyk_org, tuple(cfg.snyk_sca_args), env=tuple(cfg.snyk_sca_env.items())
    ).scan(cfg.target, cfg.out_dir)
    if sarif is None:
        scan = ScaScan(sarif=None, error=err)
    else:
        issues, findings = load_sca(sarif, cfg.exclude)
        scan = ScaScan(sarif=sarif, issues=issues, findings=findings)
    run_file = cfg.out_dir / "run.json"
    if run_file.is_file():
        result = LoopResult.model_validate_json(run_file.read_text())
    else:
        result = LoopResult(
            evaluations=[], proposals=[], candidates=[], stop_reason="sca only", usage={},
            settings=cfg.model_dump(mode="json"),
        )  # fmt: skip
    result.sca = scan
    result.sca_suppressed = (
        sorted(Ledger.load(cfg.suppressions_path).applicable(scan.findings, date.today())) if scan.findings else []
    )
    write_reports(cfg, result)
    if sarif is None:
        console.print(f"[yellow]snyk test did not produce results:[/] {err}")
    else:
        console.print(f"snyk open source: {len(scan.issues)} issue(s) {scan.counts()} -> {sarif}")


@app.command("compare")
def compare_cmd(
    a: Annotated[Path, typer.Argument(help="run.json of the first run")],
    b: Annotated[Path, typer.Argument(help="run.json of the second run")],
    a_label: Annotated[str, typer.Option("--a-label")] = "A",
    b_label: Annotated[str, typer.Option("--b-label")] = "B",
    out: Annotated[Path, typer.Option(help="Output directory")] = Path(".ouroborosast/compare"),
    title: Annotated[str, typer.Option()] = "Independent review comparison",
) -> None:
    """Compare two runs that differ in their independent review (e.g. raw LLM vs RIFT)."""
    from .compare import compare, write

    cmp = compare(a, b, a_label, b_label)
    j, h = write(cmp, out, title)
    console.print(
        f"{a_label}: {cmp.a.verified_tp} confirmed · {b_label}: {cmp.b.verified_tp} confirmed · "
        f"both {len(cmp.both)} · only {a_label} {len(cmp.only_a)} · only {b_label} {len(cmp.only_b)}"
    )
    console.print(f"wrote {h} and {j}")


@app.command("benchmark")
def benchmark_cmd(
    suite: Annotated[Path, typer.Argument(help="Suite TOML, e.g. benchmarks/node.toml.")],
    work: Annotated[Path, typer.Option(help="Where checkouts, scans and the report go.")] = Path(
        ".ouroborosast/benchmark"
    ),
    verbose: Verbose = False,
) -> None:
    """Compare engines, untuned and tuned, against labelled vulnerabilities. No LLM."""
    from .benchmark import BenchmarkError, Suite
    from .benchmark import run as run_benchmark
    from .codeql import CodeQLError
    from .snyk import SnykError

    _setup_logging(verbose)
    try:
        report, info = run_benchmark(Suite.load(suite), _config(), work.resolve())
    except (BenchmarkError, CodeQLError, SnykError) as e:
        console.print(f"[red]benchmark did not run:[/] {escape(str(e))}")
        raise typer.Exit(1) from None
    for p in info["pending"]:
        console.print(f"[yellow]needs labels:[/] {p}")
    console.print(f"report: {report}")


@app.command("render-report")
def render_report(verbose: Verbose = False) -> None:
    """Re-render report.html/.md/.json from the last run's saved run.json (no scanning, no LLM)."""
    _setup_logging(verbose)
    from .loop import LoopResult
    from .report import write_reports

    cfg = _config()
    run_file = cfg.out_dir / "run.json"
    if not run_file.is_file():
        raise typer.BadParameter(f"no saved run at {run_file}; run `ouroborosast run` first")
    result = LoopResult.model_validate_json(run_file.read_text())
    jpath, _ = write_reports(cfg, result)
    console.print(f"rendered {jpath.with_name('report.html')}")


@app.command("rules-report")
def rules_report_cmd(
    target: Target = None,
    out_dir: Annotated[
        Path | None, typer.Option(help="Where to write rules.html/.md/.json (default: the out dir).")
    ] = None,
    run: Annotated[
        Path | None, typer.Option(help="A run's run.json, to show the judge's reasoning for each accepted change.")
    ] = None,
    tests: Annotated[bool, typer.Option(help="Run each rule's OpenGrep test and show the result.")] = True,
    verbose: Verbose = False,
) -> None:
    """Catalog of every custom rule, tuned override, sanitizer and ledger entry, marking what changed.

    "Changed" is uncommitted git state of the rules directory, so in CI it means "changed by this run".
    """
    _setup_logging(verbose)
    from .rules_report import write

    cfg = _config(target=target)
    if cfg.fetch_baseline:
        fetch_baseline(cfg.baseline, cfg.baseline_dir)
    dest = out_dir or cfg.out_dir
    cat = write(cfg, dest, run_report=run, run_tests=tests)
    console.print(
        f"{len(cat.rules)} rules ({len(cat.changed())} changed), {len(cat.snyk)} Snyk proposals, "
        f"{len(cat.ledger)} ledger entries -> {dest / 'rules.html'}"
    )


@app.command()
def scan(
    target: Target = None,
    scanners: Annotated[
        list[str] | None, typer.Option("--scanner", help="Repeatable: opengrep (always), codeql.")
    ] = None,
    verbose: Verbose = False,
) -> None:
    """Scan with the effective OpenGrep rules, and CodeQL queries when enabled (no LLM). Prints SARIF paths."""
    _setup_logging(verbose)
    cfg = _config(target=target, scanners=sorted({"opengrep", *scanners}) if scanners else None)
    if cfg.fetch_baseline:
        fetch_baseline(cfg.baseline, cfg.baseline_dir)
    rs = Ruleset.load(cfg.rules_dir, cfg.rule_categories)
    eff = rs.materialise(cfg.work_dir / "effective", cfg.rule_path_excludes)
    out = OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s).scan(
        [eff], cfg.target, cfg.out_dir / "scan.sarif", cfg.exclude
    )
    from .sarif import load_findings

    findings = load_findings(out, rs.ids)
    console.print(f"{len(findings)} findings from {len(rs.ids)} rules -> {out}")
    if "codeql" in cfg.scanners:
        from .engines import CodeQLEngine

        engine = CodeQLEngine(lambda: cfg)
        queries = engine.load()
        sarif, found = engine.scan(queries, cfg.out_dir)
        console.print(f"{len(found)} findings from {len(queries.ids)} CodeQL queries -> {sarif}")


@app.command("codeql-config")
def codeql_config(
    target: Target = None,
    tuned: Annotated[
        bool, typer.Option(help="Include the tuned and custom queries (for `gate`). `run` needs the baseline alone.")
    ] = False,
    workspace: Annotated[
        Path | None, typer.Option(help="Folder the action runs in, if the target is below it (default: the target).")
    ] = None,
) -> None:
    """Write the configuration github/codeql-action needs into the target, and print its path."""
    from .codeql import CodeQL, CodeQLError, QuerySet

    cfg = _config(target=target)
    cli = CodeQL(cfg.codeql_bin, cfg.codeql_language, cfg.codeql_suite, cfg.codeql_license)
    try:
        cli.check_license()
    except CodeQLError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        raise typer.Exit(2) from e
    # The CLI is not installed yet, so an override whose baseline query is gone can't be recognised here.
    own = QuerySet.load_queries(cfg.codeql_rules_dir, cfg.codeql_language, [], keep_orphans=True).own if tuned else []
    root = workspace.resolve() if workspace else None
    print(cli.write_action_config(cfg.target.resolve(), [str(e.rule["ql"]) for e in own], cfg.exclude, root))


@app.command("test-rules")
def check_rules(
    engine: Annotated[str, typer.Option(help="opengrep or codeql (needs the CodeQL CLI).")] = "opengrep",
    verbose: Verbose = False,
) -> None:
    """Run the tests of every tuned and custom rule of one engine (CI gate)."""
    _setup_logging(verbose)
    cfg = _config()
    if engine == "codeql":
        _check_queries(cfg)
        return
    if engine != "opengrep":
        raise typer.BadParameter("--engine must be opengrep or codeql")
    if any(cfg.codeql_rules_dir.glob("*/*.ql")):
        console.print("[yellow]CodeQL queries not tested here; run test-rules --engine codeql[/]")
    og = OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s)
    failures = 0
    for d in (cfg.overrides_dir, cfg.custom_dir):
        for rule_file in sorted(d.glob("*.yaml")):
            tests = [p for p in d.glob(rule_file.stem + ".*") if p.suffix not in (".yaml", ".yml")]
            if not tests:
                console.print(f"[red]MISSING TEST[/] {rule_file}")
                failures += 1
                continue
            res = og.test(rule_file, tests[0])
            console.print(f"{'[green]PASS' if res.passed else '[red]FAIL'}[/] {rule_file}")
            failures += int(not res.passed)
    if failures:
        raise typer.Exit(1)


def _check_queries(cfg: HarnessConfig) -> None:
    from .codeql import QUERY_SUFFIX, CodeQL, QueryValidator, parse_query

    cli = CodeQL(
        cfg.codeql_bin, cfg.codeql_language, cfg.codeql_suite, cfg.codeql_license, cfg.codeql_timeout_s,
        cfg.codeql_threads, cfg.codeql_ram_mb,
    )  # fmt: skip
    val = QueryValidator(cli, cfg.target, Path(), cfg.work_dir / "codeql", cfg.exclude)
    failures = 0
    texts = [q.read_text(encoding="utf-8") for q in sorted(cfg.codeql_rules_dir.glob(f"*/*{QUERY_SUFFIX}"))]
    if texts:
        cli.compile_all(texts)  # in one call, which is far faster than one by one
    for query in sorted(cfg.codeql_rules_dir.glob(f"*/*{QUERY_SUFFIX}")):
        rule, errors = parse_query(query.read_text(encoding="utf-8"), cfg.codeql_language)
        tests = [p for p in query.parent.glob(query.stem + ".*") if p.suffix != QUERY_SUFFIX]
        if rule is not None and not errors and tests:
            errors = val.test(rule, tests[0].read_text(encoding="utf-8"), tests[0].suffix).errors
        elif not tests:
            errors = [*errors, "no test file"]
        console.print(f"{'[red]FAIL' if errors else '[green]PASS'}[/] {query} {escape('; '.join(errors[:3]))}")
        failures += bool(errors)
    if failures:
        raise typer.Exit(1)


@app.command("show-config")
def show_config() -> None:
    """Print the resolved configuration."""
    json.dump(_config().model_dump(mode="json"), sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    app()
