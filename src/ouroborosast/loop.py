"""The tuning loop.

for i in 0..N:
    evaluate   scan with effective ruleset -> triage (LLM) -> classify (OPA)
               independent LLM scan (once, cached) -> verify (LLM) -> classify (OPA)
               match -> metrics
    decide     OPA loop policy: converged | max_iterations | stalled | continue
    improve    per noisy rule:  tune (LLM) -> validate -> judge (LLM) -> OPA -> write override
               per FN cluster:  author (LLM) -> validate -> judge (LLM) -> OPA -> write custom rule
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from collections.abc import Awaitable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from . import agents
from . import codeql as cq
from . import rift as rift_mod
from . import snyk as snyk_mod
from .closed_targets import ClosedTargets, digest
from .config import HarnessConfig
from .engines import OPENGREP_KIT, CodeQLEngine, Engine, OpenGrepEngine, RuleValidator
from .llm import LLM, ApiLimitReached, BudgetExceeded, LLMRefusal
from .matching import family, match, match_codeql, match_snyk
from .models import (
    Candidate,
    Decision,
    Finding,
    IterationMetrics,
    JudgeOutput,
    ProposalRecord,
    RunEvent,
    SanitizerOutput,
    TriageRecord,
)
from .opengrep import OpenGrep
from .policy import PolicyEngine
from .rules import Ruleset, dump_rule, normalise_ext, parse_single_rule
from .sarif import annotate
from .source import iter_source_files
from .suppressions import Ledger, LedgerEntryStatus, SuppressionOutcome, propose

log = logging.getLogger(__name__)

EventLevel = Literal["info", "accept", "reject", "warn"]

_SKIPPED_JUDGE = JudgeOutput(
    decision="reject",
    posture_impact="neutral",
    overfitting_risk="high",
    generalizes=False,
    concerns=["judge not consulted: deterministic validation failed"],
    rationale="skipped",
)


class Evaluation(BaseModel):
    engine: str = "opengrep"
    iteration: int
    sarif: Path
    findings: list[Finding]
    triage: dict[str, TriageRecord]
    metrics: IterationMetrics


class LoopResult(BaseModel):
    """Everything a run produced. Saved as ``run.json`` so reports can be re-rendered."""

    evaluations: list[Evaluation]  # OpenGrep
    codeql_evaluations: list[Evaluation] = Field(default_factory=list)
    engine_stops: dict[str, str] = Field(default_factory=dict)  # why each engine stopped
    proposals: list[ProposalRecord]
    candidates: list[Candidate]
    stop_reason: str
    usage: dict[str, Any]
    stop_detail: str = ""  # why the run stopped early (budget, API account limit)
    final_sarif: Path | None = None
    codeql_sarif: Path | None = None
    events: list[RunEvent] = Field(default_factory=list)
    started_at: str = ""
    duration_s: float = 0.0
    settings: dict[str, Any] = Field(default_factory=dict)  # resolved config at run time
    suppression_outcomes: list[SuppressionOutcome] = Field(default_factory=list)  # new candidates this run
    ledger_status: list[LedgerEntryStatus] = Field(default_factory=list)  # every ledger entry vs final scan
    snyk: snyk_mod.SnykScan | None = None
    snyk_metrics: IterationMetrics | None = None
    sca: snyk_mod.ScaScan | None = None
    sca_suppressed: list[str] = Field(default_factory=list)  # SCA finding keys covered by the ledger
    sanitizers: list[snyk_mod.SanitizerProposal] = Field(default_factory=list)
    coverage: dict[str, int] = Field(default_factory=dict)  # confirmed vulns by which scanner reports them
    sanitizer_checks: list[dict[str, Any]] = Field(default_factory=list)  # standalone sanitizer-check passes

    @property
    def final_findings(self) -> list[Finding]:
        """Findings of every scanner at the end of the run: what ledger entries are checked against."""
        out = [f for evs in (self.evaluations, self.codeql_evaluations) if evs for f in evs[-1].findings]
        out += self.snyk.findings if self.snyk else []
        return out + (self.sca.findings if self.sca else [])


@dataclass
class Harness:
    cfg: HarnessConfig
    llm: LLM
    og: OpenGrep
    policy: PolicyEngine
    candidates: list[Candidate] | None = None
    attempts: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    closed: set[str] = field(default_factory=set)  # targets that are done (infeasible / exhausted)
    proposals: list[ProposalRecord] = field(default_factory=list)
    events: list[RunEvent] = field(default_factory=list)
    snyk: snyk_mod.SnykScan | None = None
    sca: snyk_mod.ScaScan | None = None
    sanitizers: list[snyk_mod.SanitizerProposal] = field(default_factory=list)
    _sanitizers_done: bool = False
    write_sanitizers: bool = True  # False = check mode: validate OpenGrep renderings but write nothing
    _t0: float = field(default_factory=time.monotonic)
    memory: ClosedTargets | None = None  # targets earlier runs closed (rules/closed-targets.yaml)
    _digests: dict[str, str] = field(default_factory=dict)  # target -> evidence digest seen this run
    _remembered: set[str] = field(default_factory=set)  # targets skipped because an earlier run closed them
    _refused: set[str] = field(default_factory=set)  # targets the proposer said cannot be done
    _engines: list[Engine] | None = None

    @property
    def engines(self) -> list[Engine]:
        """Tuned engines in run order. Each one is scanned, tuned and stopped on its own rates."""
        if self._engines is None:
            self._engines = [OpenGrepEngine(lambda: self.cfg, self.og)]
            if "codeql" in self.cfg.scanners:
                self._engines.append(CodeQLEngine(lambda: self.cfg))
        return self._engines

    @property
    def snyk_cli(self) -> snyk_mod.SnykCode:
        return snyk_mod.SnykCode(self.cfg.snyk_bin, self.cfg.snyk_org)

    def event(self, phase: str, message: str, iteration: int | None = None, level: EventLevel = "info") -> None:
        self.events.append(
            RunEvent(
                t=round(time.monotonic() - self._t0, 2),
                iteration=iteration,
                phase=phase,
                message=message,
                level=level,
            )
        )

    @property
    def target(self) -> Path:
        return self.cfg.target.resolve()

    def _iter_dir(self, i: int) -> Path:
        d = self.cfg.out_dir / f"iter-{i}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ---- evaluate -------------------------------------------------------------------
    async def classify(self, records: list[TriageRecord]) -> None:
        cls = self.policy.classifications(
            [
                {
                    "key": r.finding_key,
                    "verdict": r.verdict,
                    "confidence": r.confidence,
                    "sanitization_found": r.sanitization_found,
                    "attack_feasible": r.attack_feasible,
                    "evidence_level": r.evidence_level,
                }
                for r in records
            ]
        )
        for r in records:
            r.classification = cls.get(r.finding_key, "tp")  # type: ignore[assignment]

    async def evaluate(self, i: int, engine: Engine | None = None) -> Evaluation:
        eng = engine or self.engines[0]
        prefix = "" if eng.name == "opengrep" else f"{eng.name}-"
        out = self._iter_dir(i)
        ruleset = await asyncio.to_thread(eng.load)
        sarif, findings = await asyncio.to_thread(eng.scan, ruleset, out)
        rule_text = {rid: dump_rule(e.rule) for rid, e in ruleset.entries.items()}
        log.info("iteration %d: %d %s findings from %d rules", i, len(findings), eng.label, len(ruleset.ids))
        origins = {
            o: sum(1 for e in ruleset.entries.values() if e.origin == o) for o in ("baseline", "override", "custom")
        }
        self.event(
            "scan",
            f"{eng.label}: {len(findings)} findings from {len(ruleset.ids)} rules "
            f"({origins['baseline']} baseline, {origins['override']} tuned, {origins['custom']} custom)",
            i,
        )

        records = await self._triage_with_ledger(
            findings, rule_text, i, eng.label, task=f"triage{eng.kit.suffix}", engine=eng
        )
        triage = {r.finding_key: r for r in records}
        counts = {c: sum(1 for r in records if r.classification == c) for c in ("tp", "fp", "review")}
        self.event(
            "triage",
            f"{'' if eng.name == 'opengrep' else eng.label + ': '}LLM triage: {counts['tp']} true positive, "
            f"{counts['fp']} false positive, {counts['review']} review",
            i,
        )

        if "snyk-code" in self.cfg.scanners and self.snyk is None:
            await self.evaluate_snyk(i)
        if "snyk-sca" in self.cfg.scanners and self.sca is None:
            await self.evaluate_sca(i)
        if self.candidates is None:
            self.candidates = await self._independent_scan()
        (match if eng.name == "opengrep" else match_codeql)(self.candidates, findings, self.cfg.match_line_tolerance)
        if self.snyk is not None:
            match_snyk(self.candidates, self.snyk.findings, self.cfg.match_line_tolerance)

        view = [c.model_copy(update={"covered_by": _covered(c, eng.name)}) for c in self.candidates]
        metrics = IterationMetrics.compute(i, records, view, self.cfg.logic_cwe_ids)
        self.event(
            "metrics",
            f"{'' if eng.name == 'opengrep' else eng.label + ': '}"
            f"FP rate {metrics.fp_rate:.0%}, FN rate {metrics.fn_rate:.0%} "
            f"({metrics.false_negatives} confirmed vulnerabilities not covered"
            + (f"; {metrics.logic_flaws} authorization/logic flaws reported separately" if metrics.logic_flaws else "")
            + ")",
            i,
        )
        _dump(out / f"{prefix}findings.json", [f.model_dump() | {"key": f.key} for f in findings])
        _dump(out / f"{prefix}triage.json", [r.model_dump() for r in records])
        _dump(out / "candidates.json", [c.model_dump() | {"confirmed": c.confirmed} for c in self.candidates])
        _dump(out / f"{prefix}metrics.json", metrics.model_dump())
        return Evaluation(engine=eng.name, iteration=i, sarif=sarif, findings=findings, triage=triage, metrics=metrics)

    async def _triage_with_ledger(
        self,
        findings: list[Finding],
        rule_text: dict[str, str],
        i: int,
        scanner: str,
        task: str = "triage",
        engine: Engine | None = None,
    ) -> list[TriageRecord]:
        """Triage findings, except those an approved ledger entry already covers.

        Approved suppressions skip triage: the decision is already made and reviewed, which
        saves cost and keeps verdicts stable across iterations.
        """
        ledger = Ledger.load(self.cfg.suppressions_path)
        applied = ledger.applicable(findings, date.today())
        # A rule can match one line twice. That is one finding: judged twice, it could get two verdicts.
        to_triage = list({f.key: f for f in findings if f.key not in applied}.values())
        records = await agents.triage(
            self.llm,
            self.target,
            to_triage,
            rule_text,
            self.cfg.context_lines,
            task=task,
            exclude=self.cfg.exclude,
            kit=engine.kit if engine else OPENGREP_KIT,
        )
        await self.classify(records)
        for f in findings:
            if (e := applied.get(f.key)) is not None:
                records.append(
                    TriageRecord(
                        finding_key=f.key,
                        verdict="false_positive",
                        confidence=e.confidence,
                        rationale=f"Suppressed by {e.id} (approved by {e.approved_by}, expires {e.expires_at}): "
                        f"{e.justification}",
                        fp_reason=e.fp_reason,
                        classification="fp",
                        suppressed_by=e.id,
                    )
                )
        mine = [r for r in ledger.health(findings, date.today()) if r.health != "stale"]
        if mine:
            counts = {h: sum(1 for r in mine if r.health == h) for h in ("applied", "proposed", "expired")}
            self.event(
                "ledger",
                f"{scanner}: ledger applied {counts['applied']}, {counts['proposed']} awaiting approval, "
                f"{counts['expired']} expired",
                i,
            )
        return records

    async def evaluate_snyk(self, i: int) -> None:
        """Scan with Snyk Code once per run (its rules can't change) and triage the results."""
        out = self._iter_dir(i)
        sarif = await asyncio.to_thread(self.snyk_cli.scan, self.target, out / "snyk.sarif")
        findings, rules, ignored, excluded, ignored_findings = snyk_mod.load(sarif, self.target, self.cfg.exclude)
        self.event(
            "scan",
            f"Snyk Code: {len(findings)} open findings ({ignored} already ignored in Snyk, {excluded} outside scope)",
            i,
        )
        records = await self._triage_with_ledger(findings, rules, i, "Snyk Code", task="triage:snyk")
        counts = {c: sum(1 for r in records if r.classification == c) for c in ("tp", "fp", "review")}
        self.event(
            "triage",
            f"Snyk Code triage: {counts['tp']} true positive, {counts['fp']} false positive, {counts['review']} review",
            i,
        )
        self.snyk = snyk_mod.SnykScan(
            sarif=sarif,
            findings=findings,
            triage={r.finding_key: r for r in records},
            rules=rules,
            ignored_in_snyk=ignored,
            excluded=excluded,
            ignored=[f for f, _ in ignored_findings],
            ignored_why={f.key: why for f, why in ignored_findings},
        )
        _dump(out / "snyk-findings.json", [f.model_dump() | {"key": f.key} for f in findings])
        _dump(out / "snyk-triage.json", [r.model_dump() for r in records])

    async def evaluate_sca(self, i: int) -> None:
        """Snyk Open Source once per run. Dependency results are reported and gated, not triaged:
        a vulnerable version is a fact about the manifest, not a code pattern a model adjudicates."""
        cli = snyk_mod.SnykSCA(
            self.cfg.snyk_bin,
            self.cfg.snyk_org,
            tuple(self.cfg.snyk_sca_args),
            env=tuple(self.cfg.snyk_sca_env.items()),
        )
        sarif, err = await asyncio.to_thread(cli.scan, self.target, self.cfg.out_dir)
        if sarif is None:
            self.sca = snyk_mod.ScaScan(sarif=None, error=err)
            self.event("scan", f"Snyk Open Source: not run ({err})", i, "warn")
            return
        issues, findings = snyk_mod.load_sca(sarif, self.cfg.exclude)
        self.sca = snyk_mod.ScaScan(sarif=sarif, issues=issues, findings=findings)
        c = self.sca.counts()
        fixable = sum(1 for x in issues if x.fix)
        self.event(
            "scan",
            f"Snyk Open Source: {len(issues)} vulnerable dependency path(s) - {c['critical']} critical, "
            f"{c['high']} high, {c['medium']} medium, {c['low']} low; {fixable} with an upgrade fix",
            i,
        )

    def snyk_metrics(self, i: int) -> IterationMetrics | None:
        if self.snyk is None or self.candidates is None:
            return None
        view = [c.model_copy(update={"covered_by": c.covered_by_snyk}) for c in self.candidates]
        return IterationMetrics.compute(i, list(self.snyk.triage.values()), view, self.cfg.logic_cwe_ids)

    async def _rift_review(self) -> list[Candidate]:
        """RIFT defines the FN baseline; a separate LLM pass verifies every finding."""
        if self.cfg.rift_results is not None:
            source = self.cfg.rift_results.expanduser()
            how = f"existing results {source.name}"
        else:
            r = rift_mod.Rift(self.cfg.snyk_bin, self.cfg.snyk_org, self.cfg.rift_focus, self.cfg.rift_timeout_s)
            self.event("rift", "Running snyk rift test (this can take a while)")
            source = await asyncio.to_thread(r.scan, self.target, self._iter_dir(0) / "rift.sarif")
            how = "snyk rift test"
        cands = rift_mod.load(source, self.target, self.cfg.exclude)
        mode = "full LLM adjudication" if self.cfg.rift_verify == "adjudicate" else "CWE classification only"
        self.event("rift", f"RIFT ({how}): {len(cands)} findings in scope; {mode} with {self.cfg.model}")
        eligible = self.policy.eligible([{"key": c.finding.key, "confidence": c.confidence} for c in cands])
        to_verify = [c for c in cands if c.finding.key in eligible]
        if self.cfg.rift_verify == "adjudicate":
            verdicts = await agents.verify_candidates(self.llm, self.target, to_verify, self.cfg.context_lines)
        else:
            verdicts = await agents.classify_candidates(self.llm, to_verify)
        await self.classify(verdicts)
        by_key = {v.finding_key: v for v in verdicts}
        for c in to_verify:
            c.verified = by_key.get(c.finding.key)
        n = sum(c.confirmed for c in cands)
        self.event("rift", f"RIFT review: {len(cands)} findings, {n} confirmed by verification")
        log.info("RIFT: %d findings, %d confirmed", len(cands), n)
        return cands

    async def _independent_scan(self) -> list[Candidate]:
        if self.cfg.independent_scanner == "rift":
            return await self._rift_review()
        files = list(
            iter_source_files(
                self.target, self.cfg.llm_scan_extensions, self.cfg.exclude, self.cfg.llm_scan_max_file_bytes
            )
        )
        log.info("independent LLM scan over %d files", len(files))
        self.event("llm-scan", f"Independent LLM review of {len(files)} files")
        cands = await agents.scan(self.llm, self.target, files)
        eligible = self.policy.eligible([{"key": c.finding.key, "confidence": c.confidence} for c in cands])
        to_verify = [c for c in cands if c.finding.key in eligible]
        verdicts = await agents.triage(
            self.llm,
            self.target,
            [c.finding for c in to_verify],
            {c.finding.rule_id: "(reported by an independent manual review; no rule)" for c in to_verify},
            self.cfg.context_lines,
            task="verify",
            exclude=self.cfg.exclude,
        )
        await self.classify(verdicts)
        by_key = {v.finding_key: v for v in verdicts}
        for c in to_verify:
            c.verified = by_key.get(c.finding.key)
        log.info("LLM scan: %d candidates, %d confirmed", len(cands), sum(c.confirmed for c in cands))
        self.event(
            "llm-scan",
            f"LLM review: {len(cands)} candidates, {len(to_verify)} above confidence floor, "
            f"{sum(c.confirmed for c in cands)} confirmed by verification",
        )
        return cands

    # ---- improve --------------------------------------------------------------------
    def _remembered_closed(self, key: str, evidence: str) -> bool:
        """True when ``key`` is closed, here or by an earlier run on the same evidence."""
        self._digests[key] = evidence
        if key in self.closed:
            return True
        if self.memory is not None and self.memory.closed(key, evidence, date.today()) is not None:
            self.closed.add(key)
            self._remembered.add(key)
            return True
        return False

    def open_tune_targets(self, ev: Evaluation) -> dict[str, list[Finding]]:
        noisy: dict[str, list[Finding]] = defaultdict(list)
        for f in ev.findings:
            if ev.triage[f.key].classification == "fp":
                noisy[f.rule_id].append(f)
        return {
            rid: fs
            for rid, fs in sorted(noisy.items(), key=lambda kv: -len(kv[1]))
            if not self._remembered_closed(f"tune:{rid}", digest(f.fingerprint for f in fs))
        }

    def open_author_targets(self, engine: str = "opengrep") -> dict[str, list[Candidate]]:
        """Missed weakness classes, largest first, so the per-iteration cap goes where it closes most."""
        clusters: dict[str, list[Candidate]] = defaultdict(list)
        for c in self.candidates or []:
            if c.confirmed and not _covered(c, engine) and not c.is_logic_flaw(self.cfg.logic_cwe_ids):
                clusters[family(c.cwe)].append(c)
        return {
            k: v
            for k, v in sorted(clusters.items(), key=lambda kv: -len(kv[1]))
            if not self._remembered_closed(_author_key(engine, k), digest(c.finding.key for c in v))
        }

    def _attempt(self, key: str, reason: str) -> None:
        self.attempts[key].append(reason)
        if len(self.attempts[key]) >= self.cfg.max_attempts_per_target:
            self.closed.add(key)

    async def improve(self, ev: Evaluation) -> int:
        eng = next(e for e in self.engines if e.name == ev.engine)
        ruleset = await asyncio.to_thread(eng.load)
        validator = await asyncio.to_thread(eng.validator)
        tunes = list(self.open_tune_targets(ev).items())[: self.cfg.max_tunes_per_iteration]
        authors = list(self.open_author_targets(eng.name).items())[: self.cfg.max_new_rules_per_iteration]
        if self._remembered and ev.iteration == 0:
            self.event(
                "improve",
                f"Skipping {len(self._remembered)} target(s) earlier runs closed on unchanged evidence "
                f"({self.cfg.closed_targets_path.name}): {', '.join(sorted(self._remembered))}",
                ev.iteration,
            )
        self.event(
            "improve",
            f"{'' if eng.name == 'opengrep' else eng.label + ': '}Proposing changes: {len(tunes)} noisy rule(s) "
            f"to tune, {len(authors)} missed class(es) to author",
            ev.iteration,
        )
        # The sanitizer search writes pattern-sanitizers. A CodeQL sanitizer is a class in the query,
        # so its tuner proposes those directly.
        sanitizer_jobs = self._sanitizer_targets(ev, ruleset) if eng.name == "opengrep" else []
        if sanitizer_jobs:
            by = {sc: sum(1 for j in sanitizer_jobs if j[0] == sc) for sc in ("snyk-code", "opengrep")}
            self.event(
                "improve",
                f"Sanitizer search: {by['snyk-code']} Snyk Code rule group(s), {by['opengrep']} OpenGrep taint rule(s)",
                ev.iteration,
            )
        results = await asyncio.gather(
            *(self._sanitizer_one(ev, ruleset, validator, sc, rid, fps, why) for sc, rid, fps, why in sanitizer_jobs),
            *(self._traced(ev, rid, self._tune_one(eng, ev, ruleset, validator, rid, fps)) for rid, fps in tunes),
            *(
                self._traced(ev, cluster, self._author_one(eng, ev, ruleset, validator, cluster, misses))
                for cluster, misses in authors
            ),
        )
        return sum(results)

    async def _traced(self, ev: Evaluation, target: str, work: Awaitable[int]) -> int:
        accepted = await work
        rec = next(
            (
                p
                for p in reversed(self.proposals)
                if (p.engine, p.iteration, p.target) == (ev.engine, ev.iteration, target)
            ),
            None,
        )
        if rec is not None:
            what = "tune" if rec.kind == "tune" else "new rule"
            what = what if rec.engine == "opengrep" else f"CodeQL {what}"
            name = rec.rule_id or target
            if rec.accepted:
                self.event("decision", f"ACCEPTED {what} {name}: {rec.summary}", ev.iteration, "accept")
            else:
                why = "; ".join(rec.decision.reasons[:3]) if rec.decision else "no decision"
                self.event("decision", f"rejected {what} {name}: {why}", ev.iteration, "reject")
        return accepted

    def _sanitizer_targets(
        self, ev: Evaluation, ruleset: Ruleset
    ) -> list[tuple[str, str, list[Finding], dict[str, str]]]:
        """Groups of safe-judged taint findings that may share a sanitizing function.

        Snyk Code (once per run): triaged false positives plus findings already ignored in
        Snyk, whose justifications are the evidence. OpenGrep (each iteration, once per rule):
        false positives of taint-mode rules where triage found the input sanitised.
        """
        jobs: list[tuple[str, str, list[Finding], dict[str, str]]] = []
        if self.snyk is not None and not self._sanitizers_done:
            self._sanitizers_done = True
            groups: dict[str, list[Finding]] = defaultdict(list)
            why: dict[str, str] = {}
            for f in self.snyk.findings:
                t = self.snyk.triage.get(f.key)
                if t is not None and t.classification == "fp" and not t.suppressed_by and f.flow:
                    groups[f.rule_id].append(f)
                    why[f.key] = f"triage: {t.fp_reason or ''} {t.rationale}"
            for f in self.snyk.ignored:
                if f.flow:
                    groups[f.rule_id].append(f)
                    why[f.key] = f"ignored in Snyk: {self.snyk.ignored_why.get(f.key, '')}"
            for rid, fs in sorted(groups.items(), key=lambda kv: -len(kv[1]))[: self.cfg.max_sanitizer_proposals]:
                jobs.append(("snyk-code", rid, fs, {f.key: why[f.key] for f in fs}))
        og_groups: dict[str, list[Finding]] = defaultdict(list)
        for f in ev.findings:
            t = ev.triage.get(f.key)
            entry = ruleset.get(f.rule_id)
            if (
                t is not None
                and t.classification == "fp"
                and t.sanitization_found == "yes"
                and entry is not None
                and entry.rule.get("mode") == "taint"
                and f"sanitize:{f.rule_id}" not in self.closed
            ):
                og_groups[f.rule_id].append(f)
        for rid, fs in sorted(og_groups.items(), key=lambda kv: -len(kv[1]))[: self.cfg.max_sanitizer_proposals]:
            self.closed.add(f"sanitize:{rid}")
            jobs.append(("opengrep", rid, fs, {f.key: f"triage: {ev.triage[f.key].rationale}" for f in fs}))
        return jobs

    async def _sanitizer_one(
        self,
        ev: Evaluation,
        ruleset: Ruleset,
        validator: RuleValidator,
        scanner: str,
        rid: str,
        fps: list[Finding],
        why: dict[str, str],
    ) -> int:
        i = ev.iteration
        try:
            out = await agents.sanitizer(
                self.llm, self.target, fps, why, self.cfg.context_lines, exclude=self.cfg.exclude
            )
        except LLMRefusal as e:
            self.event("decision", f"rejected sanitizer for {rid}: proposer declined ({e})", i, "reject")
            return 0
        covered = [fps[k] for k in out.clears if 0 <= k < len(fps)]
        checks = snyk_mod.check(self.target, out, covered, self.cfg.exclude, require_rule_keys=scanner == "snyk-code")
        verdict = _SKIPPED_JUDGE
        det_ok = bool(
            out.feasible and covered and not checks.errors and checks.fqn_ends_with_name and checks.first_party
        )
        if det_ok:
            evidence = "Findings it would clear:\n" + "\n".join(
                f"- {f.location} {f.rule_id}: flow {' -> '.join(f.flow[:15])}; {why.get(f.key, '')[:300]}"
                for f in covered
            )
            try:
                verdict = await agents.judge_sanitizer(
                    self.llm, self.target, out, checks.model_dump_json(indent=2), evidence
                )
            except LLMRefusal as e:
                verdict = _SKIPPED_JUDGE.model_copy(update={"concerns": [f"judge declined: {e}"]})
        decision = self.policy.snyk_sanitizer(
            {
                "feasible": out.feasible,
                "checks": checks.model_dump(),
                "clears": [f.key for f in covered],
                "judge": verdict.model_dump(mode="json"),
            }
        )
        # When the proposer finds no sanitizer, its explanation is the reason; check failures
        # on empty fields would only be noise.
        reasons = (
            [f"no first-party sanitizer: {out.reasoning[:400]}"]
            if not out.feasible
            else list(decision["reasons"]) + checks.errors
        )
        accepted = bool(decision["allow"])
        if accepted and scanner == "opengrep":
            accepted, extra = await self._apply_og_sanitizer(ev, ruleset, validator, rid, out, covered, verdict)
            reasons += extra
        ignored = sum(1 for f in covered if self.snyk is not None and f.key in self.snyk.ignored_why)
        fqn = out.fully_qualified_name or out.function_name
        key = f"{scanner}|{rid}|{fqn}|{out.sanitizer_type}|{sorted(out.rule_keys)}"
        sid = "san-" + hashlib.sha256(key.encode()).hexdigest()[:10]
        prop = snyk_mod.SanitizerProposal(
            id=sid,
            scanner=scanner,
            rule_id=rid,
            evidence=", ".join(
                x for x, n in (("false positives", len(covered) - ignored), ("Snyk ignores", ignored)) if n
            ),
            fully_qualified_name=out.fully_qualified_name or out.function_name or "(none)",
            function_name=out.function_name,
            defined_in=out.defined_in,
            type=out.sanitizer_type,
            rule_keys=out.rule_keys if scanner == "snyk-code" else [],
            language=snyk_mod.language(rid) if scanner == "snyk-code" else "",
            clears=[f.fingerprint for f in covered],
            clears_locations=[f.location for f in covered],
            reasoning=out.reasoning,
            judge=verdict if det_ok else None,
            decision_reasons=reasons,
            accepted=accepted,
        )
        self.sanitizers.append(prop)
        where = "Snyk Code custom sanitizer" if scanner == "snyk-code" else "OpenGrep pattern-sanitizers"
        if prop.accepted:
            tail = (
                "needs a person to create it in Snyk" if scanner == "snyk-code" else "written as a tuned rule override"
            )
            self.event(
                "decision",
                f"{'PROPOSED' if scanner == 'snyk-code' else 'ACCEPTED'} {where} {prop.fully_qualified_name} "
                f"for {rid.rsplit('.', 1)[-1]}: clears {len(covered)} finding(s); {tail}",
                i,
                "accept",
            )
            return 1
        short = "; ".join(reasons[:3]) or (out.reasoning[:200] if not out.feasible else "")
        self.event("decision", f"rejected {where} for {rid.rsplit('.', 1)[-1]}: {short}", i, "reject")
        return 0

    async def _apply_og_sanitizer(
        self,
        ev: Evaluation,
        ruleset: Ruleset,
        validator: RuleValidator,
        rid: str,
        out: SanitizerOutput,
        covered: list[Finding],
        verdict: JudgeOutput,
    ) -> tuple[bool, list[str]]:
        """Render an approved sanitizer into the OpenGrep taint rule and run the normal tune gates."""
        entry = ruleset.get(rid)
        if entry is None:
            return False, ["rule no longer in the ruleset"]
        name = out.function_name.strip()
        rule = json.loads(json.dumps(entry.rule))
        san = {"pattern-either": [{"pattern": f"{name}(...)"}, {"pattern": f"$OBJ.{name}(...)"}]}
        rule["pattern-sanitizers"] = [*(rule.get("pattern-sanitizers") or []), san]
        test_code = entry.upstream_test.read_text(errors="replace") if entry.upstream_test else ""
        ext = entry.upstream_test.suffix if entry.upstream_test else ".js"
        previous = [f for f in ev.findings if f.rule_id == rid]
        fp_keys = {f.key for f in covered}
        tuned, report, _new = await asyncio.to_thread(
            validator.tune, rid, entry.rule, dump_rule(rule), test_code, ext, entry.upstream_test, previous, fp_keys
        )
        rec = ProposalRecord(
            kind="tune", iteration=ev.iteration, target=rid, rule_id=rid,
            summary=f"pattern-sanitizers += {name}(...) (sanitizer candidate)", reasoning=out.reasoning,
            before_rule=dump_rule(entry.rule), after_rule=dump_rule(rule), test_code=test_code or None,
            targets=[f.location for f in covered], validation=report, judge=verdict,
        )  # fmt: skip
        # The rule's upstream tests double as the proposal tests: every `ruleid:` case must
        # still match. A rule without upstream tests can't prove that, so the gate denies it.
        decision = self.policy.rule_change(
            {"validation": report.model_dump(mode="json"), "judge": verdict.model_dump(mode="json")}
        )
        rec.decision = Decision.model_validate(decision)
        self.proposals.append(rec)
        if rec.decision.allow and tuned is not None:
            if self.write_sanitizers:
                ruleset.write_override(rid, tuned, test_code or f"// ok: {entry.id}\n", ext)
            else:
                rec.summary += " [check mode: validated, not written]"
            rec.accepted = True
            return True, []
        return False, [f"OpenGrep tune gate: {r}" for r in rec.decision.reasons]

    async def _repair_yaml(self, rule_yaml: str, key: str, iteration: int) -> str:
        """Give a proposal that fails to parse one syntax-only repair before validating it.

        Unquoted flow mappings in patterns (``{ ..., secure: true }``) were the most common
        single reason proposals died; the repair keeps a good rule from costing a whole
        iteration. A repair that still fails to parse is discarded.
        """
        _, errors = parse_single_rule(rule_yaml)
        if not errors or not errors[0].startswith("YAML parse error"):
            return rule_yaml
        try:
            fixed = (await agents.repair_yaml(self.llm, rule_yaml, errors[0])).rule_yaml
        except LLMRefusal:
            return rule_yaml
        if parse_single_rule(fixed)[0] is None:
            return rule_yaml
        self.event("improve", f"Repaired YAML syntax of the {key} proposal", iteration)
        return fixed

    async def _repair_query(self, eng: Engine, text: str, key: str, iteration: int) -> str:
        """Up to two compile-error repairs of a CodeQL proposal, the counterpart of ``_repair_yaml``."""
        for _ in range(2):
            errors = await asyncio.to_thread(eng.errors, text)
            if not errors:
                return text
            try:
                fixed = (await agents.repair_query(self.llm, text, errors)).query
            except LLMRefusal:
                return text
            if not fixed.strip() or fixed == text:
                return text
            self.event("improve", f"Asked for a compile fix of the {key} proposal: {errors[0][:160]}", iteration)
            text = fixed
        return text

    async def _repair(self, eng: Engine, text: str, key: str, iteration: int) -> str:
        if eng.name == "codeql":
            return await self._repair_query(eng, text, key, iteration)
        return await self._repair_yaml(text, key, iteration)

    async def _tune_one(
        self, eng: Engine, ev: Evaluation, ruleset: Ruleset, validator: RuleValidator, rid: str, fps: list[Finding]
    ) -> int:
        key = f"tune:{rid}"
        entry = ruleset.get(rid)
        rec = ProposalRecord(kind="tune", engine=eng.name, iteration=ev.iteration, target=rid, rule_id=rid)
        self.proposals.append(rec)
        if entry is None:
            self.closed.add(key)
            return 0
        rec.before_rule = dump_rule(entry.rule)
        rec.targets = [f.location for f in fps]
        previous = [f for f in ev.findings if f.rule_id == rid]
        fp_keys = {f.key for f in fps}
        tps = [(f, ev.triage.get(f.key)) for f in previous if f.key not in fp_keys]
        try:
            prop = await agents.tune(
                self.llm,
                self.target,
                entry.rule,
                entry.baseline_rule,
                eng.upstream_text(entry),
                [(f, ev.triage[f.key]) for f in fps],
                tps,
                self.attempts[key],
                self.cfg.context_lines,
                kit=eng.kit,
                context=await asyncio.to_thread(eng.context, entry.rule),
            )
        except LLMRefusal as e:
            self._attempt(key, f"proposer declined: {e}")
            return 0
        rec.summary = prop.summary or prop.reasoning[:300]
        rec.reasoning = prop.reasoning
        rec.test_code = prop.test_code or None
        if not prop.can_tune:
            self.closed.add(key)
            self._refused.add(key)
            rec.decision = Decision(allow=False, reasons=[f"proposer: not tunable - {prop.reasoning[:300]}"])
            return 0

        prop.rule_yaml = await self._repair(eng, prop.rule_yaml, key, ev.iteration)
        rule, report, new_hits = await asyncio.to_thread(
            validator.tune,
            rid,
            entry.rule,
            prop.rule_yaml,
            prop.test_code,
            prop.test_file_extension,
            entry.upstream_test,
            previous,
            fp_keys,
        )
        rec.validation = report
        rec.after_rule = dump_rule(rule) if rule else prop.rule_yaml
        if new_hits:
            report.new_findings_fp = await self._count_fp(new_hits, rule, eng)
        deterministic_ok = (
            rule is not None
            and report.schema_valid
            and report.opengrep_valid
            and (report.upstream_tests is None or report.upstream_tests.passed)
            and report.proposal_tests is not None
            and report.proposal_tests.passed
            and not report.tps_lost
            and report.fps_removed
        )
        verdict = _SKIPPED_JUDGE
        if deterministic_ok and rule is not None:
            evidence = _tune_evidence(fps, ev.triage, previous, report.fps_removed)
            try:
                verdict = await agents.judge(
                    self.llm, "tune", entry.rule, rule, prop.test_code, report, evidence, rec.summary, kit=eng.kit
                )
            except LLMRefusal as e:
                verdict = _SKIPPED_JUDGE.model_copy(update={"concerns": [f"judge declined: {e}"]})
        rec.judge = verdict
        decision = self.policy.rule_change(
            {"validation": report.model_dump(mode="json"), "judge": verdict.model_dump(mode="json")}
        )
        rec.decision = Decision.model_validate(decision)
        if rec.decision.allow and rule is not None:
            ruleset.write_override(rid, rule, prop.test_code, normalise_ext(prop.test_file_extension))
            rec.accepted = True
            self.attempts.pop(key, None)
            log.info("accepted tuning for %s: removed %d FP", rid, len(report.fps_removed))
            return 1
        self._attempt(key, "; ".join(report.schema_errors[:2] + rec.decision.reasons + verdict.concerns)[:800])
        return 0

    async def _author_one(
        self,
        eng: Engine,
        ev: Evaluation,
        ruleset: Ruleset,
        validator: RuleValidator,
        cluster: str,
        misses: list[Candidate],
    ) -> int:
        key = _author_key(eng.name, cluster)
        rec = ProposalRecord(
            kind="new_rule",
            engine=eng.name,
            iteration=ev.iteration,
            target=cluster,
            targets=[c.finding.location for c in misses],
        )
        self.proposals.append(rec)
        related = [
            f"- {rid}: {str(e.rule.get('message', ''))[:160]}"
            for rid, e in ruleset.entries.items()
            if any(family(c) == cluster for c in _rule_cwes(e.rule))
        ][:25]
        try:
            prop = await agents.author(
                self.llm, self.target, cluster, misses, related, self.attempts[key], self.cfg.context_lines, kit=eng.kit
            )
        except LLMRefusal as e:
            self._attempt(key, f"author declined: {e}")
            return 0
        rec.summary = prop.summary or prop.feasibility_reasoning[:300]
        rec.reasoning = prop.feasibility_reasoning
        rec.test_code = prop.test_code or None
        if not prop.feasible:
            self.closed.add(key)
            self._refused.add(key)
            rec.decision = Decision(allow=False, reasons=[f"author: not feasible - {prop.feasibility_reasoning[:300]}"])
            return 0

        prop.rule_yaml = await self._repair(eng, prop.rule_yaml, key, ev.iteration)
        rule, report, on_target, others = await asyncio.to_thread(
            validator.new_rule, prop.rule_yaml, prop.test_code, prop.test_file_extension, misses
        )
        rec.validation = report
        rec.after_rule = dump_rule(rule) if rule else prop.rule_yaml
        rec.rule_id = str(rule.get("id")) if rule else None
        if others and rule is not None:
            report.new_findings_fp = await self._count_fp(others, rule, eng)
        deterministic_ok = (
            rule is not None
            and report.schema_valid
            and report.opengrep_valid
            and report.proposal_tests is not None
            and report.proposal_tests.passed
            and report.targeted_hit
        )
        verdict = _SKIPPED_JUDGE
        if deterministic_ok and rule is not None:
            evidence = (
                "Target false negatives:\n"
                + "\n".join(f"- {c.finding.location} {c.title}: {c.description}" for c in misses)
                + f"\nRule hits on targets: {[h.location for h in on_target]}"
                + f"\nOther hits: {[h.location for h in others]}"
            )
            try:
                verdict = await agents.judge(
                    self.llm, "new_rule", None, rule, prop.test_code, report, evidence, rec.summary, kit=eng.kit
                )
            except LLMRefusal as e:
                verdict = _SKIPPED_JUDGE.model_copy(update={"concerns": [f"judge declined: {e}"]})
        rec.judge = verdict
        decision = self.policy.new_rule(
            {
                "feasible": prop.feasible,
                "facts": eng.facts(rule or {}),
                "existing_ids": ruleset.ids,
                "validation": report.model_dump(mode="json"),
                "judge": verdict.model_dump(mode="json"),
            }
        )
        rec.decision = Decision.model_validate(decision)
        if rec.decision.allow and rule is not None:
            ruleset.write_custom(rule, prop.test_code, normalise_ext(prop.test_file_extension))
            rec.accepted = True
            self.attempts.pop(key, None)
            log.info("accepted new rule %s for %s", rule["id"], cluster)
            return 1
        self._attempt(key, "; ".join(report.schema_errors[:2] + rec.decision.reasons + verdict.concerns)[:800])
        return 0

    async def _count_fp(self, hits: list[Finding], rule: dict[str, Any] | None, eng: Engine) -> int:
        text = {h.rule_id: dump_rule(rule) if rule else "" for h in hits}
        recs = await agents.triage(
            self.llm,
            self.target,
            hits,
            text,
            self.cfg.context_lines,
            task="triage:new",
            exclude=self.cfg.exclude,
            kit=eng.kit,
        )
        await self.classify(recs)
        # Hits that land on a confirmed LLM finding are true positives by construction.
        confirmed = [c for c in self.candidates or [] if c.confirmed]
        fps = 0
        for h, r in zip(hits, recs, strict=True):
            on_confirmed = any(
                c.finding.path == h.path and abs(c.finding.start_line - h.start_line) <= 3 for c in confirmed
            )
            fps += int(r.classification == "fp" and not on_confirmed)
        return fps

    async def sanitizer_check(self) -> dict[str, Any]:
        """Sanitizer search on its own: scan, triage, search both scanners. No independent review,
        no tuning loop. Returns the check record that is attached to the target's run report."""
        started = datetime.now(UTC).isoformat(timespec="seconds")
        self._t0 = time.monotonic()
        self.candidates = []  # the search doesn't need the FN baseline
        self.event("sanitizer-check", f"Sanitizer check started: scanners {', '.join(self.cfg.scanners)}")
        ev = await self.evaluate(0)
        ruleset = self.engines[0].load()
        validator = self.engines[0].validator()
        jobs = self._sanitizer_targets(ev, ruleset)
        og_fps = sum(1 for t in ev.triage.values() if t.classification == "fp")
        og_sanitised = sum(1 for t in ev.triage.values() if t.classification == "fp" and t.sanitization_found == "yes")
        self.event(
            "sanitizer-check",
            f"OpenGrep: {og_fps} FP(s), {og_sanitised} judged sanitised; Snyk Code: "
            f"{sum(1 for t in (self.snyk.triage.values() if self.snyk else []) if t.classification == 'fp')} FP(s), "
            f"{len(self.snyk.ignored) if self.snyk else 0} already ignored in Snyk; {len(jobs)} group(s) searched",
        )
        await asyncio.gather(
            *(self._sanitizer_one(ev, ruleset, validator, sc, rid, fps, why) for sc, rid, fps, why in jobs)
        )
        if any(sp.scanner == "snyk-code" for sp in self.sanitizers) and self.write_sanitizers:
            snyk_mod.save_proposals(self.cfg.sanitizers_path, self.sanitizers)
        return {
            "at": started,
            "duration_s": round(time.monotonic() - self._t0, 1),
            "scanners": list(self.cfg.scanners),
            "mode": "write" if self.write_sanitizers else "check (nothing written)",
            "opengrep_findings": len(ev.findings),
            "opengrep_fps": og_fps,
            "opengrep_sanitised_fps": og_sanitised,
            "snyk_findings": len(self.snyk.findings) if self.snyk else None,
            "snyk_fps": sum(1 for t in self.snyk.triage.values() if t.classification == "fp") if self.snyk else None,
            "snyk_ignored": len(self.snyk.ignored) if self.snyk else None,
            "groups_searched": [{"scanner": sc, "rule_id": rid, "findings": len(fps)} for sc, rid, fps, _ in jobs],
            "candidates": [sp.model_dump(mode="json") for sp in self.sanitizers],
            "events": [e.model_dump() for e in self.events],
            "usage": self.llm.usage.as_dict(),
        }

    # ---- drive ----------------------------------------------------------------------
    async def run(self) -> LoopResult:
        started = datetime.now(UTC).isoformat(timespec="seconds")
        self._t0 = time.monotonic()
        self.event("run", f"Run started: target {self.target.name}, up to {self.cfg.max_iterations} iteration(s)")
        if self.cfg.remember_closed_targets and self.memory is None:
            self.memory = ClosedTargets.load(self.cfg.closed_targets_path)
        for eng in self.engines:
            if ready := await asyncio.to_thread(eng.prepare):
                self.event("run", ready)
        runs: dict[str, list[Evaluation]] = {eng.name: [] for eng in self.engines}
        evaluations = runs["opengrep"]
        by_iteration: list[dict[str, Any]] = []
        accepted_last: dict[str, int] = {}
        stops: dict[str, str] = {}
        stop, stop_detail = "max_iterations", ""
        try:
            for i in range(self.cfg.max_iterations + 1):
                mark = self.llm.usage.snapshot()
                try:
                    for eng in self.engines:
                        if eng.name in stops:
                            continue
                        try:
                            outcome = await self._iteration(i, eng, runs[eng.name], accepted_last.get(eng.name, 0))
                        except cq.CodeQLError as e:
                            # The scan worked when the run started. Keep what the other engine does.
                            self.event("scan", f"CodeQL stopped: {e}", i, "warn")
                            outcome = "error"
                            stop_detail = f"CodeQL stopped: {e}"
                        if isinstance(outcome, str):
                            stops[eng.name] = outcome
                        else:
                            accepted_last[eng.name] = outcome
                finally:
                    delta = self.llm.usage.snapshot().minus(mark)
                    by_iteration.append({"iteration": i, **delta.as_dict()})
                    self.event(
                        "usage",
                        f"Iteration {i} LLM usage: {delta.calls} calls (+{delta.cache_hits} cached), "
                        f"{delta.input_tokens + delta.cache_read_tokens + delta.cache_write_tokens:,} in / "
                        f"{delta.output_tokens:,} out tokens, ${delta.cost_usd:.2f}",
                        i,
                    )
                if len(stops) == len(self.engines):
                    # "converged" only when every engine did; otherwise the first reason one did not.
                    stop = next((r for r in stops.values() if r != "converged"), "converged")
                    break
        except BudgetExceeded as e:
            log.error("%s", e)
            self.event("policy", f"Stopped: {e}", level="warn")
            stop, stop_detail = "budget", str(e)
        except ApiLimitReached as e:
            # Account-level refusal (usage limit, credit). Keep what earlier iterations accepted
            # and report it; the partial iteration's work is dropped.
            self.event("policy", f"Stopped: Anthropic API account limit: {e}", level="warn")
            stop, stop_detail = "api_limit", str(e)

        self._save_memory()
        outcomes: list[SuppressionOutcome] = []
        ledger_status: list[LedgerEntryStatus] = []
        if evaluations:
            outcomes, ledger_status = self.update_ledger([evs[-1] for evs in runs.values() if evs], started)

        sarifs: dict[str, Path] = {}
        for eng in self.engines:
            if evs := runs[eng.name]:
                last = evs[-1]
                name = "triaged.sarif" if eng.name == "opengrep" else f"{eng.name}-triaged.sarif"
                sarifs[eng.name] = self.cfg.out_dir / name
                annotate(last.sarif, sarifs[eng.name], last.findings, last.triage, eng.load().ids)
        return LoopResult(
            evaluations=evaluations,
            codeql_evaluations=runs.get("codeql", []),
            engine_stops=stops,
            proposals=self.proposals,
            candidates=self.candidates or [],
            stop_reason=stop,
            stop_detail=stop_detail,
            usage={**self.llm.usage.as_dict(), "by_iteration": by_iteration},
            final_sarif=sarifs.get("opengrep"),
            codeql_sarif=sarifs.get("codeql"),
            events=self.events,
            started_at=started,
            duration_s=round(time.monotonic() - self._t0, 1),
            settings=self.cfg.model_dump(mode="json") | {"policy_digest": getattr(self.policy, "digest", "")},
            suppression_outcomes=outcomes,
            ledger_status=ledger_status,
            snyk=self.snyk,
            snyk_metrics=self.snyk_metrics(evaluations[-1].iteration) if evaluations else None,
            sca=self.sca,
            sca_suppressed=self._sca_suppressed(),
            sanitizers=self.sanitizers,
            coverage=self._coverage(),
        )

    def _propose_snyk_ignores(
        self,
        ledger: Ledger,
        routed: list[Finding],
        triage: dict[str, TriageRecord],
        pending: set[str],
        evidence: str,
    ) -> list[SuppressionOutcome]:
        """Snyk Code FPs the suppression policy would accept become Snyk ignore proposals.

        The decision then lives in Snyk (Consistent Ignores), so it applies in the UI, IDE
        and PR checks too, not only in this harness's gate. Existing ledger entries keep
        working; the policy runs against a scratch copy so nothing new lands in the ledger.
        """
        if self.snyk is None:
            return []
        scratch = Ledger(ledger.path, [e.model_copy(deep=True) for e in ledger.entries.values()])
        outs = propose(
            scratch,
            self.policy,
            routed,
            triage,
            self.proposals,
            self.cfg.max_attempts_per_target,
            date.today(),
            evidence=evidence,
            sanitizer_pending=pending,
        )
        by_key = {f.key: f for f in routed}
        props: list[snyk_mod.IgnoreProposal] = []
        for o in outs:
            f = by_key.get(o.finding_key)
            if o.outcome not in ("auto", "human") or f is None or not f.external_id:
                continue
            t = triage[f.key]
            props.append(
                snyk_mod.IgnoreProposal(
                    finding_id=f.external_id,
                    rule_id=f.rule_id.removeprefix(snyk_mod.PREFIX),
                    path=f.path,
                    line=f.start_line,
                    reason=" ".join(t.rationale.split())[:500],
                    fp_reason=t.fp_reason,
                    confidence=t.confidence,
                    proposed_at=date.today().isoformat(),
                    evidence=evidence,
                )
            )
            o.outcome = "snyk_ignore"
            o.entry_id = f.external_id
        ignored = {f.external_id for f in self.snyk.ignored if f.external_id}
        if snyk_mod.save_ignore_proposals(self.cfg.snyk_ignores_path, props, ignored):
            self.event("ledger", f"Snyk Code: {len(props)} false positive(s) proposed as Snyk ignores")
        return [o for o in outs if o.outcome != "existing"]

    def _save_memory(self) -> None:
        """Record targets the proposer refused this run, with the evidence they were refused on.

        Targets closed because attempts ran out on judge or validation rejections are not
        recorded; see ``closed_targets``.
        """
        if self.memory is None:
            return
        today = date.today()
        for key in sorted(self._refused - self._remembered):
            if key not in self._digests:
                continue
            kind = "tune" if key.startswith("tune:") else "new_rule"
            rec = next(
                (p for p in reversed(self.proposals) if p.kind == kind and _proposal_key(p) == key),
                None,
            )
            reasons = (rec.decision.reasons if rec and rec.decision else []) or self.attempts.get(key, [])
            self.memory.record(
                key, self._digests[key], "; ".join(reasons) or "closed", today, self.cfg.closed_target_ttl_days
            )
        self.memory.prune(today)
        if self.memory.save():
            self.event(
                "run", f"Updated {self.cfg.closed_targets_path.name}: {len(self.memory.entries)} closed target(s)"
            )

    def _sca_suppressed(self) -> list[str]:
        if self.sca is None or not self.sca.findings:
            return []
        applied = Ledger.load(self.cfg.suppressions_path).applicable(self.sca.findings, date.today())
        return sorted(applied)

    def _coverage(self) -> dict[str, int]:
        confirmed = [c for c in self.candidates or [] if c.confirmed]
        if self.snyk is None:
            return {
                "opengrep": sum(bool(c.covered_by) for c in confirmed),
                "neither": sum(not c.covered_by for c in confirmed),
            }
        return {
            "both": sum(bool(c.covered_by and c.covered_by_snyk) for c in confirmed),
            "opengrep_only": sum(bool(c.covered_by and not c.covered_by_snyk) for c in confirmed),
            "snyk_only": sum(bool(c.covered_by_snyk and not c.covered_by) for c in confirmed),
            "neither": sum(not c.covered_by and not c.covered_by_snyk for c in confirmed),
        }

    def update_ledger(
        self, finals: list[Evaluation], run_id: str
    ) -> tuple[list[SuppressionOutcome], list[LedgerEntryStatus]]:
        ledger = Ledger.load(self.cfg.suppressions_path)
        snyk_findings = self.snyk.findings if self.snyk else []
        findings = [f for ev in finals for f in ev.findings] + snyk_findings
        triage = {k: t for ev in finals for k, t in ev.triage.items()} | (self.snyk.triage if self.snyk else {})
        pending = {fp for s in self.sanitizers if s.accepted for fp in s.clears}
        # Snyk findings with a Snyk finding id become ignore proposals; ones without (older
        # CLI output) stay on the ledger path.
        routed = [f for f in snyk_findings if f.external_id] if self.cfg.snyk_fps_to_ignores else []
        routed_keys = {f.key for f in routed}
        ledger_findings = [f for f in findings if f.key not in routed_keys]
        outcomes: list[SuppressionOutcome] = []
        if self.cfg.propose_suppressions:
            evidence = f"run {run_id}, triage {self.cfg.model}"
            outcomes = propose(
                ledger,
                self.policy,
                ledger_findings,
                triage,
                self.proposals,
                self.cfg.max_attempts_per_target,
                date.today(),
                evidence=evidence,
                sanitizer_pending=pending,
            )
            if routed:
                outcomes += self._propose_snyk_ignores(ledger, routed, triage, pending, evidence)
        if any(sp.scanner == "snyk-code" for sp in self.sanitizers) and (
            self.cfg.sanitizers_path.exists()
            or any(sp.accepted and sp.scanner == "snyk-code" for sp in self.sanitizers)
        ):
            snyk_mod.save_proposals(self.cfg.sanitizers_path, self.sanitizers)
        if self.snyk is not None:
            snyk_mod.annotate(
                self.snyk.sarif, self.cfg.out_dir / "snyk-triaged.sarif", self.snyk.findings, self.snyk.triage
            )
        ledger.touch(findings)
        if ledger.entries or outcomes:
            ledger.save()
        by = {
            o: sum(1 for x in outcomes if x.outcome == o)
            for o in ("auto", "human", "defer", "rule_review", "deny", "snyk_ignore")
        }
        if outcomes:
            self.event(
                "ledger",
                f"Suppression candidates: {by['auto']} auto-approved, {by['human']} awaiting a named approver, "
                f"{by['defer']} deferred to tuning, {by['rule_review']} sent to rule-tier review, {by['deny']} denied, "
                f"{by['snyk_ignore']} proposed as Snyk ignores",
                finals[-1].iteration,
            )
        return outcomes, ledger.health(findings, date.today())

    async def _iteration(self, i: int, eng: Engine, evaluations: list[Evaluation], accepted_last: int) -> str | int:
        """Evaluate, decide, improve one engine. Returns its stop reason, or the number of accepted changes."""
        ev = await self.evaluate(i, eng)
        mine = [p for p in self.proposals if p.engine == eng.name]
        ev.metrics.rules_tuned = sum(1 for p in mine if p.accepted and p.kind == "tune")
        ev.metrics.rules_added = sum(1 for p in mine if p.accepted and p.kind == "new_rule")
        ev.metrics.proposals_rejected = sum(1 for p in mine if not p.accepted)
        evaluations.append(ev)
        open_targets = len(self.open_tune_targets(ev)) + len(self.open_author_targets(eng.name))
        decision = self.policy.loop(
            {
                "iteration": i,
                "max_iterations": self.cfg.max_iterations,
                "previous_accepted": accepted_last,
                "open_targets": open_targets,
                "metrics": ev.metrics.model_dump(),
            }
        )
        log.info("iteration %d metrics %s -> %s", i, ev.metrics.model_dump(), decision)
        verdict = "continue" if decision["continue"] else "stop"
        who = "OPA loop policy" if eng.name == "opengrep" else f"OPA loop policy for {eng.label}"
        self.event("policy", f"{who}: {verdict} ({decision['reason']})", i)
        if not decision["continue"]:
            return str(decision["reason"])
        accepted = await self.improve(ev)
        _dump(
            self._iter_dir(i) / "proposals.json",
            [p.model_dump(mode="json") for p in self.proposals if p.iteration == i],
        )
        return accepted


def _covered(c: Candidate, engine: str) -> list[str]:
    return c.covered_by if engine == "opengrep" else c.covered_by_codeql


def _author_key(engine: str, cluster: str) -> str:
    """Attempt and closed-target key of a missed class. OpenGrep's stays as earlier runs saved it."""
    return f"author:{cluster}" if engine == "opengrep" else f"author:{engine}:{cluster}"


def _proposal_key(p: ProposalRecord) -> str:
    return f"tune:{p.target}" if p.kind == "tune" else _author_key(p.engine, p.target)


def _rule_cwes(rule: dict[str, Any]) -> list[str]:
    cwe = (rule.get("metadata") or {}).get("cwe", [])
    return [str(c) for c in (cwe if isinstance(cwe, list) else [cwe])]


def _tune_evidence(
    fps: list[Finding], triage: dict[str, TriageRecord], previous: list[Finding], removed: list[str]
) -> str:
    lines = ["False positives targeted (with triage rationale):"]
    for f in fps:
        t = triage[f.key]
        lines.append(
            f"- {f.location} [{'removed' if f.key in removed else 'still matched'}] {t.fp_reason}: {t.rationale}"
        )
    keep = [f for f in previous if f.key not in {x.key for x in fps}]
    lines.append("Findings of this rule that must be kept: " + (", ".join(f.location for f in keep) or "none"))
    return "\n".join(lines)


def _dump(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str))
