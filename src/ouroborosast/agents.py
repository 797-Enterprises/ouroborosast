"""LLM agents: triage, scan, tune, author, judge.

Each agent assembles a prompt, calls the ``LLM`` protocol with a structured output
schema and returns harness models. None of them decides anything final: verdicts go
through OPA, and rule proposals go through deterministic validation, the judge, then
OPA.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import logging
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import prompts
from .callees import callee_context, definitions
from .engines import OPENGREP_KIT, PromptKit
from .llm import LLM, LLMRefusal
from .models import (
    Candidate,
    CweClassOutput,
    Finding,
    JudgeOutput,
    QueryRepairOutput,
    RuleAuthorOutput,
    RuleTuneOutput,
    SanitizerOutput,
    ScanOutput,
    Span,
    TriageOutput,
    TriageRecord,
    ValidationReport,
    YamlRepairOutput,
)
from .rules import dump_rule
from .source import excerpt, numbered, read_lines, untrusted

log = logging.getLogger(__name__)


def _finding_block(i: int, f: Finding) -> str:
    flow = f"\n    data flow: {' -> '.join(f.flow[:25])}" if f.flow else ""
    return (
        f"[{i}] rule={f.rule_id} lines={f.start_line}-{f.end_line} cwe={','.join(f.cwe) or 'n/a'}\n"
        f"    message: {f.message.strip()[:600]}{flow}"
    )


# ---- triage -----------------------------------------------------------------------

FLOW_STEPS_SHOWN = 8
FLOW_STEP_CONTEXT = 6


def flow_context(root: Path, path: str, lo: int, hi: int, group: Sequence[Finding]) -> str:
    """Code at each data-flow step the main excerpt doesn't already show (bounded)."""
    seen: list[tuple[str, int]] = []
    parts: list[str] = []
    for f in group:
        for step in f.flow:
            p, _, line = step.rpartition(":")
            if not p or not line.isdigit():
                continue
            n = int(line)
            if (p == path and lo <= n <= hi) or any(q == p and abs(m - n) <= FLOW_STEP_CONTEXT for q, m in seen):
                continue
            lines = read_lines(root, p)
            if not lines:
                continue
            seen.append((p, n))
            body = numbered(lines, n - FLOW_STEP_CONTEXT, n + FLOW_STEP_CONTEXT)
            parts.append(untrusted(f"{p} (flow step at line {n})", body))
            if len(parts) >= FLOW_STEPS_SHOWN:
                break
        if len(parts) >= FLOW_STEPS_SHOWN:
            break
    return ("\n\nCode at the data-flow steps outside the excerpt above:\n" + "\n".join(parts)) if parts else ""


def _flagged_lines(path: str, group: Sequence[Finding]) -> set[int]:
    lines: set[int] = set()
    for f in group:
        lines.update(range(f.start_line, f.end_line + 1))
        for step in f.flow:
            p, _, n = step.rpartition(":")
            if p == path and n.isdigit():
                lines.add(int(n))
    return lines


def _shown(root: Path, path: str, lo: int, hi: int, context_lines: int) -> tuple[int, int]:
    """Line range of ``path`` that ``excerpt`` puts in the prompt."""
    n = len(read_lines(root, path))
    return (1, n) if n <= context_lines * 4 else (lo - context_lines, hi + context_lines)


async def triage(
    llm: LLM,
    root: Path,
    findings: Sequence[Finding],
    rule_yaml: dict[str, str],
    context_lines: int,
    task: str = "triage",
    exclude: Sequence[str] = (),
    kit: PromptKit = OPENGREP_KIT,
) -> list[TriageRecord]:
    """Triage findings, one LLM call per file. Refusals/errors fail safe to 'uncertain'.

    Besides the excerpt and the data-flow steps, the prompt carries the definitions of
    first-party functions called on the flagged lines, so a custom sanitizer in another
    module is judged from its implementation rather than its name.
    """
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.path].append(f)

    async def one(path: str, group: list[Finding]) -> list[TriageRecord]:
        lo = min(f.start_line for f in group)
        hi = max(f.end_line for f in group)
        rules = sorted({f.rule_id for f in group})
        rules_text = "\n\n".join(f"# {r}\n{rule_yaml.get(r, '(rule text unavailable)')}" for r in rules)
        user = (
            f"Rules that produced these findings:\n```{kit.fence}\n{rules_text}\n```\n\n"
            "Findings:\n"
            + "\n".join(_finding_block(i, f) for i, f in enumerate(group))
            + "\n\n"
            + untrusted(path, excerpt(root, path, lo, hi, context_lines))
            + flow_context(root, path, lo - context_lines, hi + context_lines, group)
            + callee_context(
                root, path, _flagged_lines(path, group), _shown(root, path, lo, hi, context_lines), exclude
            )
        )
        try:
            out = await llm.structured(role="worker", task=task, system=kit.triage, user=user, schema=TriageOutput)
            verdicts = {v.index: v for v in out.verdicts}
        except LLMRefusal as e:
            log.warning("triage declined for %s: %s", path, e)
            verdicts = {}
        records = []
        for i, f in enumerate(group):
            v = verdicts.get(i)
            records.append(
                TriageRecord(
                    finding_key=f.key,
                    verdict=v.verdict if v else "uncertain",
                    confidence=v.confidence if v else 0.0,
                    rationale=v.rationale if v else "no verdict returned (refusal or error); kept visible",
                    fp_reason=v.fp_reason if v else None,
                    cwe=v.cwe if v else None,
                    sanitization_found=v.sanitization_found if v else "unsure",
                    attack_feasible=v.attack_feasible if v else "unsure",
                    evidence_level=v.evidence_level if v else "insufficient",
                )
            )
        return records

    results = await asyncio.gather(*(one(p, g) for p, g in by_file.items()))
    return [r for batch in results for r in batch]


# ---- independent scan -------------------------------------------------------------


async def scan(llm: LLM, root: Path, files: Sequence[Path]) -> list[Candidate]:
    file_list = "\n".join(f"- {p.as_posix()}" for p in files)

    async def one(rel: Path) -> list[Candidate]:
        lines = read_lines(root, rel)
        if not lines:
            return []
        user = f"Repository files:\n{file_list}\n\nFile under review:\n" + untrusted(rel.as_posix(), numbered(lines))
        try:
            out = await llm.structured(role="worker", task="scan", system=prompts.SCAN, user=user, schema=ScanOutput)
        except LLMRefusal as e:
            log.warning("scan declined for %s: %s", rel, e)
            return []
        cands = []
        for s in out.findings:
            start = max(1, min(s.start_line, len(lines)))
            end = max(start, min(s.end_line, len(lines)))
            f = Finding(
                rule_id=f"llm:{s.cwe}",
                path=rel.as_posix(),
                start_line=start,
                end_line=end,
                message=f"{s.title}: {s.description}",
                snippet="\n".join(lines[start - 1 : end]),
                severity=s.severity,
                cwe=[s.cwe],
                source="llm",
            )
            cands.append(
                Candidate(
                    finding=f,
                    locations=[Span(path=f.path, start_line=start, end_line=end)],
                    title=s.title,
                    description=s.description,
                    confidence=s.confidence,
                )
            )
        return cands

    results = await asyncio.gather(*(one(p) for p in files))
    return [c for batch in results for c in batch]


# ---- rule tuning ------------------------------------------------------------------


def _case_list(title: str, root: Path, items: Sequence[tuple[Finding, TriageRecord | None]], ctx: int) -> str:
    if not items:
        return f"{title}: none\n"
    parts = [f"{title}:"]
    for f, t in items:
        why = f"\n    triage: {t.verdict} ({t.confidence:.2f}) {t.fp_reason or ''} - {t.rationale}" if t else ""
        parts.append(
            f"- {f.location}{why}\n" + untrusted(f.path, excerpt(root, f.path, f.start_line, f.end_line, min(ctx, 12)))
        )
    return "\n".join(parts) + "\n"


async def tune(
    llm: LLM,
    root: Path,
    rule: dict[str, Any],
    baseline_rule: dict[str, Any] | None,
    upstream_test: str | None,
    fps: Sequence[tuple[Finding, TriageRecord]],
    tps: Sequence[tuple[Finding, TriageRecord | None]],
    history: Sequence[str],
    ctx: int,
    kit: PromptKit = OPENGREP_KIT,
    context: str = "",
) -> RuleTuneOutput:
    user = [f"Current rule:\n```{kit.fence}\n{dump_rule(rule)}```"]
    if baseline_rule is not None:
        user.append(f"Original upstream rule (for reference):\n```{kit.fence}\n{dump_rule(baseline_rule)}```")
    if context:
        user.append(f"Library source the query is built on (read-only):\n```{kit.fence}\n{context}\n```")
    if upstream_test:
        user.append(f"Upstream test file (must keep passing, cannot be edited):\n```\n{upstream_test[:12000]}\n```")
    user.append(_case_list("False positives to eliminate", root, fps, ctx))
    user.append(_case_list("True positives that must still match", root, tps, ctx))
    if history:
        user.append("Earlier proposals for this rule were rejected:\n" + "\n".join(f"- {h}" for h in history))
    return await llm.structured(
        role="worker", task=f"tune{kit.suffix}", system=kit.tune, user="\n\n".join(user), schema=kit.tune_schema
    )


# ---- rule authoring ---------------------------------------------------------------


async def author(
    llm: LLM,
    root: Path,
    cluster: str,
    misses: Sequence[Candidate],
    related_rules: Sequence[str],
    history: Sequence[str],
    ctx: int,
    kit: PromptKit = OPENGREP_KIT,
) -> RuleAuthorOutput:
    parts = [f"Weakness class: {cluster}", "Confirmed vulnerabilities the ruleset missed:"]
    for c in misses:
        spans = c.locations or [Span(path=c.finding.path, start_line=c.finding.start_line, end_line=c.finding.end_line)]
        cwes = sorted(set(c.finding.cwe) | ({c.verified.cwe} if c.verified and c.verified.cwe else set()))
        parts.append(
            f"- {c.finding.location} {c.title} ({', '.join(cwes) or 'CWE n/a'})\n  {c.description[:2500]}\n"
            f"  verification: {c.verified.rationale if c.verified else 'n/a'}\n"
            + "\n".join(
                untrusted(s.path, excerpt(root, s.path, s.start_line, s.end_line, min(ctx, 15))) for s in spans[:4]
            )
        )
    if related_rules:
        parts.append("Existing rules in the same weakness class (do not duplicate):\n" + "\n".join(related_rules))
    if history:
        parts.append("Earlier proposals for this class were rejected:\n" + "\n".join(f"- {h}" for h in history))
    return await llm.structured(
        role="worker",
        task=f"author{kit.suffix}",
        system=kit.author,
        user="\n\n".join(parts),
        schema=kit.author_schema,
    )


async def repair_yaml(llm: LLM, rule_yaml: str, error: str) -> YamlRepairOutput:
    """One syntax-only repair of a rule document that failed to parse."""
    user = f"Parser error:\n{error}\n\n" + untrusted("rule.yaml", rule_yaml)
    return await llm.structured(
        role="worker", task="repair", system=prompts.REPAIR_YAML, user=user, schema=YamlRepairOutput, effort="low"
    )


async def repair_query(llm: LLM, query: str, errors: Sequence[str]) -> QueryRepairOutput:
    """One compile-error repair of a CodeQL query."""
    user = "Compiler errors:\n" + "\n".join(f"- {e}" for e in errors[:10]) + "\n\n" + untrusted("query.ql", query)
    return await llm.structured(
        role="worker", task="repair:codeql", system=prompts.REPAIR_QUERY, user=user, schema=QueryRepairOutput
    )


# ---- judge ------------------------------------------------------------------------


def unified_diff(before: dict[str, Any] | None, after: dict[str, Any], ext: str = "yaml") -> str:
    a = dump_rule(before).splitlines(keepends=True) if before else []
    b = dump_rule(after).splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, f"before.{ext}", f"after.{ext}"))


async def judge(
    llm: LLM,
    kind: str,
    before: dict[str, Any] | None,
    after: dict[str, Any],
    test_code: str,
    validation: ValidationReport,
    evidence: str,
    proposer_summary: str,
    kit: PromptKit = OPENGREP_KIT,
) -> JudgeOutput:
    user = "\n\n".join(
        [
            f"Change type: {kind}",
            f"Proposer's summary (claims to verify, not facts): {proposer_summary}",
            f"Diff:\n```diff\n{unified_diff(before, after, kit.rule_file)}```",
            f"Proposed test file:\n```\n{test_code[:8000]}\n```",
            "Deterministic validation report:\n```json\n"
            + json.dumps(validation.model_dump(mode="json"), indent=2)
            + "\n```",
            evidence,
        ]
    )
    return await llm.structured(
        role="judge", task=f"judge:{kind}{kit.suffix}", system=kit.judge, user=user, schema=JudgeOutput
    )


# ---- Snyk Code custom sanitizers ------------------------------------------------------


async def sanitizer(
    llm: LLM, root: Path, findings: Sequence[Finding], why: dict[str, str], ctx: int, exclude: Sequence[str] = ()
) -> SanitizerOutput:
    parts = ["Taint findings judged safe (triage verdict or Snyk ignore justification):"]
    for i, f in enumerate(findings):
        parts.append(
            f"[{i}] rule={f.rule_id} at {f.location}\n    message: {f.message[:400]}\n"
            f"    data flow: {' -> '.join(f.flow[:25]) or 'n/a'}\n"
            f"    why it was judged safe: {why.get(f.key, 'n/a')[:600]}"
        )
    files: list[str] = []
    for f in findings:
        for step in [*f.flow[:25], f.location]:
            path = step.rsplit(":", 1)[0]
            if path not in files:
                files.append(path)
    # Files defining the first-party helpers called at the findings: the candidate sanitizer
    # usually lives in a module that is not itself on the data-flow path.
    for f in findings:
        for d in definitions(root, f.path, _flagged_lines(f.path, [f]), exclude):
            if d.path not in files:
                files.append(d.path)
    for path in files[:10]:
        parts.append(untrusted(path, excerpt(root, path, 1, 1, 400)))
    return await llm.structured(
        role="worker", task="sanitizer", system=prompts.SANITIZER, user="\n\n".join(parts), schema=SanitizerOutput
    )


async def judge_sanitizer(llm: LLM, root: Path, proposal: SanitizerOutput, checks: str, evidence: str) -> JudgeOutput:
    definition = untrusted(proposal.defined_in, excerpt(root, proposal.defined_in, 1, 1, 400))
    user = "\n\n".join(
        [
            "Proposed custom sanitizer (claims to verify, not facts):\n```json\n"
            + proposal.model_dump_json(indent=2)
            + "\n```",
            f"Deterministic checks:\n```json\n{checks}\n```",
            "Source of the file that defines the function:\n" + definition,
            evidence,
        ]
    )
    return await llm.structured(
        role="judge", task="judge:sanitizer", system=prompts.SANITIZER_JUDGE, user=user, schema=JudgeOutput
    )


# ---- verification of multi-location findings (RIFT) -----------------------------------


async def verify_candidates(
    llm: LLM, root: Path, candidates: Sequence[Candidate], ctx: int, task: str = "verify:rift"
) -> list[TriageRecord]:
    """Verify each finding with every location it cites, one call per finding.

    Reviewers like RIFT describe flaws that span files (a route, its middleware, the model),
    so the verifier must see all of them, not just the primary location.
    """

    async def one(c: Candidate) -> TriageRecord:
        spans = c.locations or []
        excerpts = [untrusted(s.path, excerpt(root, s.path, s.start_line, s.end_line, min(ctx, 20))) for s in spans[:6]]
        user = (
            "Finding reported by an independent code review (no rule):\n"
            f"[0] title: {c.title}\n    severity: {c.finding.severity}\n    description: {c.description[:3000]}\n"
            "    locations: " + ", ".join(f"{s.path}:{s.start_line}-{s.end_line}" for s in spans) + "\n\n"
            "Code at the cited locations:\n" + "\n".join(excerpts)
        )
        try:
            out = await llm.structured(role="worker", task=task, system=prompts.TRIAGE, user=user, schema=TriageOutput)
            v = next((x for x in out.verdicts if x.index == 0), None)
        except LLMRefusal as e:
            log.warning("verification declined for %s: %s", c.finding.location, e)
            v = None
        return TriageRecord(
            finding_key=c.finding.key,
            verdict=v.verdict if v else "uncertain",
            confidence=v.confidence if v else 0.0,
            rationale=v.rationale if v else "no verdict returned (refusal or error)",
            fp_reason=v.fp_reason if v else None,
            cwe=v.cwe if v else None,
            sanitization_found=v.sanitization_found if v else "unsure",
            attack_feasible=v.attack_feasible if v else "unsure",
            evidence_level=v.evidence_level if v else "insufficient",
        )

    return list(await asyncio.gather(*(one(c) for c in candidates)))


async def classify_candidates(llm: LLM, candidates: Sequence[Candidate]) -> list[TriageRecord]:
    """Keep the reviewer's verdict (RIFT adjudicates on its backend); only assign a CWE, cheaply."""

    async def one(c: Candidate) -> TriageRecord:
        spans = ", ".join(f"{s.path}:{s.start_line}-{s.end_line}" for s in c.locations[:6])
        user = untrusted("finding", f"title: {c.title}\ndescription: {c.description[:2500]}\nlocations: {spans}")
        try:
            out = await llm.structured(
                role="worker", task="classify:rift", system=prompts.CLASSIFY, user=user, schema=CweClassOutput,
                effort="low",
            )  # fmt: skip
            cwe, why = out.cwe, out.rationale
        except LLMRefusal:
            cwe, why = None, "CWE classification declined"
        return TriageRecord(
            finding_key=c.finding.key,
            verdict="true_positive",
            confidence=c.confidence,
            rationale=f"Adjudicated by RIFT; CWE assigned by classifier. {why}",
            cwe=cwe,
            attack_feasible="yes",
            evidence_level="moderate",
        )

    return list(await asyncio.gather(*(one(c) for c in candidates)))
