"""Deterministic CI gate: scanners + ledger + OPA, no model calls.

The tuning loop runs on a schedule and is the only place the LLM is involved. Pull
requests run this gate instead: it is fast, free and reproducible, and it trusts only
reviewed artefacts (the tuned/custom rules and the active ledger entries).
"""

from __future__ import annotations

import logging
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field

from .codeql import CodeQLError
from .config import HarnessConfig
from .engines import CodeQLEngine
from .models import Finding, TriageRecord
from .opengrep import OpenGrep
from .policy import PolicyEngine
from .rules import Ruleset, fetch_baseline
from .sarif import annotate, load_findings
from .snyk import ScaIssue, SnykCode, SnykError, SnykSCA, annotate_sca, load_sca
from .snyk import annotate as snyk_annotate
from .snyk import load as snyk_load
from .suppressions import Ledger

log = logging.getLogger(__name__)

_SEV = {"ERROR": "ERROR", "WARNING": "WARNING", "NOTE": "INFO", "INFO": "INFO", "NONE": "INFO"}


class GateResult(BaseModel):
    passed: bool
    reasons: list[str]
    warnings: list[str]
    counts: dict[str, int]
    suppressed: int
    total: int
    ledger_ok: bool
    sarif: list[Path] = Field(default_factory=list)
    blocking: list[str] = Field(default_factory=list)  # locations of unsuppressed findings over a limit
    sca_counts: dict[str, int] = Field(default_factory=dict)  # unsuppressed dependency issues by severity
    sca_suppressed: int = 0


def run_gate(cfg: HarnessConfig, policy: PolicyEngine, today: date | None = None) -> GateResult:
    today = today or date.today()
    out = cfg.out_dir / "gate"
    out.mkdir(parents=True, exist_ok=True)
    if cfg.fetch_baseline:
        fetch_baseline(cfg.baseline, cfg.baseline_dir)
    rs = Ruleset.load(cfg.rules_dir, cfg.rule_categories)
    eff = rs.materialise(cfg.work_dir / "effective-gate", cfg.rule_path_excludes)
    og_sarif = OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s).scan(
        [eff], cfg.target, out / "opengrep.sarif", cfg.exclude
    )
    findings: list[Finding] = load_findings(og_sarif, rs.ids)
    snyk_findings: list[Finding] = []
    snyk_sarif: Path | None = None
    snyk_error = ""
    if "snyk-code" in cfg.scanners:
        try:
            snyk_sarif = SnykCode(cfg.snyk_bin, cfg.snyk_org).scan(cfg.target, out / "snyk.sarif")
            snyk_findings, _, _, _, _ = snyk_load(snyk_sarif, cfg.target, cfg.exclude)
        except SnykError as e:  # fail closed through policy, but still emit the OpenGrep SARIF
            snyk_error = " ".join(str(e).split())[:300]
            log.error("Snyk Code did not run: %s", snyk_error)

    codeql_findings: list[Finding] = []
    codeql_sarif: Path | None = None
    codeql_ids: list[str] = []
    codeql_error = ""
    if "codeql" in cfg.scanners:
        engine = CodeQLEngine(lambda: cfg)
        try:
            queries = engine.load()
            codeql_ids = queries.ids
            codeql_sarif, codeql_findings = engine.scan(queries, out)
        except CodeQLError as e:
            codeql_error = " ".join(str(e).split())[:300]
            log.error("CodeQL did not run: %s", codeql_error)

    sca_issues: list[ScaIssue] = []
    sca_findings: list[Finding] = []
    sca_sarif: Path | None = None
    sca_error = ""
    if "snyk-sca" in cfg.scanners:
        sca_sarif, sca_error = SnykSCA(
            cfg.snyk_bin, cfg.snyk_org, tuple(cfg.snyk_sca_args), env=tuple(cfg.snyk_sca_env.items())
        ).scan(cfg.target, out)
        if sca_sarif is not None:
            sca_issues, sca_findings = load_sca(sca_sarif, cfg.exclude)

    ledger_ok = True
    try:
        ledger = Ledger.load(cfg.suppressions_path)
    except Exception as e:  # fail closed: a bad ledger suppresses nothing
        log.error("suppression ledger unreadable (%s); applying no suppressions", e)
        ledger, ledger_ok = Ledger(cfg.suppressions_path), False
    everything = findings + codeql_findings + snyk_findings
    applied = ledger.applicable(everything, today)
    expired = sum(1 for r in ledger.health(everything, today) if r.health == "expired")
    visible = [f for f in everything if f.key not in applied]
    counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for f in visible:
        counts[_SEV.get(f.severity.upper(), "WARNING")] += 1

    sca_applied = ledger.applicable(sca_findings, today)
    sca_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for i in sca_issues:
        if i.finding_key not in sca_applied:
            sca_counts[i.severity] += 1
    decision = policy.gate(
        {
            "counts": counts,
            "ledger_ok": ledger_ok,
            "expired": expired,
            "codeql": {"ran": codeql_sarif is not None, "error": codeql_error} if "codeql" in cfg.scanners else None,
            "snyk_code": {"ran": snyk_sarif is not None, "error": snyk_error} if "snyk-code" in cfg.scanners else None,
            "sca": {
                "ran": sca_sarif is not None,
                "counts": sca_counts,
                "error": sca_error,
                "no_manifest": sca_error.startswith("no supported manifest"),
            }
            if "snyk-sca" in cfg.scanners
            else None,
        }
    )
    triage = {
        f.key: TriageRecord(
            finding_key=f.key,
            verdict="false_positive",
            confidence=ent.confidence,
            rationale=f"approved by {ent.approved_by}, expires {ent.expires_at}: {ent.justification}",
            classification="fp",
            suppressed_by=ent.id,
        )
        for f in everything
        if (ent := applied.get(f.key)) is not None
    }
    sarifs = [out / "opengrep-gated.sarif"]
    annotate(og_sarif, sarifs[0], findings, triage, rs.ids)
    if codeql_sarif is not None:
        sarifs.append(out / "codeql-gated.sarif")
        annotate(codeql_sarif, sarifs[-1], codeql_findings, triage, codeql_ids)
    if snyk_sarif is not None:
        sarifs.append(out / "snyk-gated.sarif")
        snyk_annotate(snyk_sarif, sarifs[-1], snyk_findings, triage)
    if sca_sarif is not None:
        sarifs.append(out / "snyk-sca-gated.sarif")
        annotate_sca(
            sca_sarif, sarifs[-1], sca_issues,
            {k: f"{e.id} (approved by {e.approved_by}): {e.justification}" for k, e in sca_applied.items()},
        )  # fmt: skip
    limits = policy.threshold("gate_max")
    blocking = [
        f"{_SEV.get(f.severity.upper(), 'WARNING')} {f.rule_id.rsplit('.', 1)[-1]} {f.location}"
        for f in visible
        if int(limits.get(_SEV.get(f.severity.upper(), "WARNING"), -1)) >= 0
    ]
    return GateResult(
        passed=bool(decision["pass"]),
        reasons=list(decision["reasons"]),
        warnings=list(decision["warnings"]),
        counts=counts,
        suppressed=len(applied),
        total=len(everything),
        ledger_ok=ledger_ok,
        sarif=sarifs,
        blocking=sorted(blocking),
        sca_counts=sca_counts if "snyk-sca" in cfg.scanners else {},
        sca_suppressed=len(sca_applied),
    )
