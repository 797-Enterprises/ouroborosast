"""Domain models shared across the harness.

Two families live here:

* Internal records (``Finding``, ``Candidate``, ``IterationMetrics`` ...) that the loop
  passes around and serialises into reports.
* LLM output schemas (suffix ``Output``) used with structured outputs. Keep these flat
  and free of numeric bound constraints: structured outputs validate types and enums,
  and the harness clamps numbers itself.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Verdict = Literal["true_positive", "false_positive", "uncertain"]
Tri = Literal["yes", "no", "unsure"]
EvidenceLevel = Literal["insufficient", "limited", "moderate", "strong"]
FinalClass = Literal["tp", "fp", "review"]
Severity = Literal["ERROR", "WARNING", "INFO"]


def _clamp01(v: float) -> float:
    return max(0.0, min(1.0, float(v)))


# --------------------------------------------------------------------------------------
# Internal records
# --------------------------------------------------------------------------------------


class Finding(BaseModel):
    """A single scanner result, normalised from SARIF (OpenGrep) or from the LLM scanner."""

    rule_id: str
    path: str
    start_line: int
    end_line: int
    message: str = ""
    snippet: str = ""
    severity: str = "WARNING"
    cwe: list[str] = Field(default_factory=list)
    source: Literal["opengrep", "codeql", "llm"] = "opengrep"
    fingerprint: str = ""  # suppression identity; see sarif.fingerprint()
    flow: list[str] = Field(default_factory=list)  # taint flow steps "path:line" (Snyk Code)
    external_id: str = ""  # scanner's own finding id (Snyk Code: snyk/asset/finding/v1)

    @property
    def key(self) -> str:
        """Stable identity across iterations (independent of SARIF fingerprint formats)."""
        raw = f"{self.source}|{self.rule_id}|{self.path}|{self.start_line}|{self.snippet.strip()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def location(self) -> str:
        return f"{self.path}:{self.start_line}"


class TriageRecord(BaseModel):
    finding_key: str
    verdict: Verdict
    confidence: float
    rationale: str
    fp_reason: str | None = None
    cwe: str | None = None
    classification: FinalClass = "review"  # decided by OPA policy, not by the LLM
    # Decomposed evidence (separate from severity), so policy can require *why* a finding
    # is safe rather than trusting one confidence number. Defaults are the fail-safe values.
    sanitization_found: Tri = "unsure"
    attack_feasible: Tri = "unsure"
    evidence_level: EvidenceLevel = "insufficient"
    suppressed_by: str | None = None  # ledger entry id when an approved suppression applied

    @field_validator("confidence")
    @classmethod
    def _clamp(cls, v: float) -> float:
        return _clamp01(v)


class Span(BaseModel):
    path: str
    start_line: int
    end_line: int


class Candidate(BaseModel):
    """A vulnerability reported by the independent review (LLM or RIFT), before and after verification."""

    finding: Finding  # primary location
    locations: list[Span] = Field(default_factory=list)  # every location the reviewer cited (incl. primary)
    reviewer: str = "llm"  # "llm" | "rift"
    title: str
    description: str
    confidence: float
    verified: TriageRecord | None = None
    covered_by: list[str] = Field(default_factory=list)  # OpenGrep finding keys
    covered_by_snyk: list[str] = Field(default_factory=list)  # Snyk Code finding keys
    covered_by_codeql: list[str] = Field(default_factory=list)  # CodeQL finding keys

    @property
    def confirmed(self) -> bool:
        return self.verified is not None and self.verified.classification == "tp"

    @property
    def cwe(self) -> str:
        """Verification's CWE when it gave one, else the reviewer's."""
        if self.verified is not None and self.verified.cwe:
            return self.verified.cwe
        return self.finding.cwe[0] if self.finding.cwe else ""

    def is_logic_flaw(self, logic_cwes: Collection[int]) -> bool:
        m = re.search(r"CWE-(\d+)", self.cwe, re.IGNORECASE)
        return m is not None and int(m.group(1)) in logic_cwes


class IterationMetrics(BaseModel):
    iteration: int
    opengrep_findings: int  # findings of the engine being measured; the name predates CodeQL
    true_positives: int
    false_positives: int
    review: int
    llm_confirmed: int
    false_negatives: int
    fp_rate: float
    fn_rate: float
    precision: float
    recall: float
    suppressed: int = 0  # FPs covered by an approved ledger entry (still counted in false_positives)
    logic_flaws: int = 0  # confirmed, uncovered authorization/logic flaws: reported, kept out of fn_rate
    fp_rate_effective: float = 0.0  # FP share of what a developer sees after suppressions
    rules_tuned: int = 0
    rules_added: int = 0
    proposals_rejected: int = 0

    @classmethod
    def compute(
        cls,
        iteration: int,
        triage: list[TriageRecord],
        candidates: list[Candidate],
        logic_cwes: Collection[int] = (),
    ) -> IterationMetrics:
        tp = sum(1 for t in triage if t.classification == "tp")
        fp = sum(1 for t in triage if t.classification == "fp")
        review = sum(1 for t in triage if t.classification == "review")
        confirmed = [c for c in candidates if c.confirmed]
        missed = [c for c in confirmed if not c.covered_by]
        # Authorization and business-logic flaws (IDOR, missing auth checks) need knowledge of
        # who may access what; no pattern rule expresses that. They stay visible as
        # logic_flaws but do not count as rule false negatives.
        logic = sum(1 for c in missed if c.is_logic_flaw(logic_cwes))
        fn = len(missed) - logic
        # "review" findings are kept as positives: unresolved means we don't get to
        # count them as noise. They are counted against neither rate.
        positives = tp + fp
        fp_rate = fp / positives if positives else 0.0
        real = tp + fn
        fn_rate = fn / real if real else 0.0
        suppressed = sum(1 for t in triage if t.suppressed_by)
        visible = positives - suppressed
        fp_eff = (fp - suppressed) / visible if visible else 0.0
        return cls(
            iteration=iteration,
            opengrep_findings=len(triage),
            true_positives=tp,
            false_positives=fp,
            review=review,
            llm_confirmed=len(confirmed),
            false_negatives=fn,
            fp_rate=round(fp_rate, 4),
            fn_rate=round(fn_rate, 4),
            precision=round(1 - fp_rate, 4),
            recall=round(1 - fn_rate, 4),
            suppressed=suppressed,
            fp_rate_effective=round(fp_eff, 4),
            logic_flaws=logic,
        )


class TestOutcome(BaseModel):
    passed: bool
    expected_lines: list[int] = Field(default_factory=list)
    reported_lines: list[int] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ValidationReport(BaseModel):
    """Deterministic evidence about a proposed rule. Fed to both the judge and OPA."""

    schema_valid: bool
    schema_errors: list[str] = Field(default_factory=list)
    opengrep_valid: bool = False  # the engine accepts it: `opengrep validate`, or the query compiles
    upstream_tests: TestOutcome | None = None  # baseline rule's own test file, if any
    proposal_tests: TestOutcome | None = None  # tests the LLM wrote with the proposal
    targeted_hit: bool = False  # new rule: fires on the FN it was written for
    fps_removed: list[str] = Field(default_factory=list)
    tps_lost: list[str] = Field(default_factory=list)
    new_findings: list[str] = Field(default_factory=list)
    new_findings_fp: int = 0
    mutation: dict[str, object] = Field(default_factory=dict)


class Decision(BaseModel):
    allow: bool
    reasons: list[str] = Field(default_factory=list)


class RunEvent(BaseModel):
    """One step of a run, for the HTML timeline. ``t`` is seconds since run start."""

    t: float
    iteration: int | None = None
    phase: str
    message: str
    level: Literal["info", "accept", "reject", "warn"] = "info"


class ProposalRecord(BaseModel):
    kind: Literal["tune", "new_rule"]
    engine: str = "opengrep"
    iteration: int
    target: str  # rule id (tune) or CWE cluster (new rule)
    rule_id: str | None = None
    summary: str = ""
    reasoning: str = ""
    before_rule: str | None = None  # YAML of the rule being tuned
    after_rule: str | None = None  # YAML proposed by the LLM, as parsed
    test_code: str | None = None
    targets: list[str] = Field(default_factory=list)  # FN locations (new rule) or FP locations (tune)
    validation: ValidationReport | None = None
    judge: JudgeOutput | None = None
    decision: Decision | None = None
    accepted: bool = False


# --------------------------------------------------------------------------------------
# LLM output schemas
# --------------------------------------------------------------------------------------


class FindingVerdictOutput(BaseModel):
    index: int = Field(description="Index of the finding in the request list.")
    verdict: Verdict
    confidence: float = Field(description="0.0-1.0 confidence in the verdict.")
    rationale: str = Field(description="Two to four sentences grounded in the code shown.")
    fp_reason: (
        Literal[
            "not_user_controlled",
            "sanitized_or_encoded",
            "safe_api_usage",
            "test_or_example_code",
            "dead_code",
            "pattern_too_broad",
            "configuration_not_applicable",
            "other",
        ]
        | None
    ) = Field(None, description="Required when verdict is false_positive.")
    cwe: str | None = Field(None, description="Best CWE for the issue, e.g. 'CWE-79'.")
    sanitization_found: Tri = Field(
        description="Is attacker-influenced data neutralised (encoded, escaped, validated, parameterised) "
        "before the sink, in the code shown?"
    )
    attack_feasible: Tri = Field(description="Can an attacker actually reach and trigger the sink as deployed?")
    evidence_level: EvidenceLevel = Field(
        description="How much of the deciding code you could see: strong = the full path from source to sink; "
        "moderate = the sink and its immediate inputs; limited = only the sink; insufficient = not enough."
    )


class TriageOutput(BaseModel):
    verdicts: list[FindingVerdictOutput]


class ScanFindingOutput(BaseModel):
    title: str
    cwe: str = Field(description="CWE id, e.g. 'CWE-89'.")
    severity: Severity
    start_line: int
    end_line: int
    description: str = Field(description="Source, sink and why the path is exploitable.")
    confidence: float


class ScanOutput(BaseModel):
    findings: list[ScanFindingOutput]


class RuleTuneOutput(BaseModel):
    can_tune: bool = Field(description="False if the FPs cannot be removed without losing true positives.")
    reasoning: str
    rule_yaml: str = Field("", description="Complete YAML document: `rules:` with exactly one rule.")
    test_code: str = Field("", description="Test file with `ruleid:` / `ok:` annotation comments for the cases above.")
    test_file_extension: str = Field(".js", description="Extension for the test file, e.g. '.js'.")
    summary: str = Field("", description="One line describing the change.")


class RuleAuthorOutput(BaseModel):
    feasible: bool = Field(description="False if a pattern/taint rule cannot reasonably express the issue.")
    feasibility_reasoning: str
    rule_yaml: str = Field("", description="Complete YAML document: `rules:` with exactly one rule.")
    test_code: str = Field("", description="Test file with `ruleid:` and `ok:` annotation comments.")
    test_file_extension: str = Field(".js")
    summary: str = ""


class QueryTuneOutput(RuleTuneOutput):
    rule_yaml: str = Field("", description="The complete revised CodeQL query file (.ql), metadata comment included.")
    test_code: str = Field(
        "", description="Source file with `ruleid:` / `ok:` annotation comments for the cases above."
    )


class QueryAuthorOutput(RuleAuthorOutput):
    feasible: bool = Field(description="False if a CodeQL query cannot reasonably express the issue.")
    rule_yaml: str = Field("", description="The complete CodeQL query file (.ql), metadata comment included.")
    test_code: str = Field("", description="Source file with `ruleid:` and `ok:` annotation comments.")


class QueryRepairOutput(BaseModel):
    query: str = Field(description="The corrected CodeQL query file, complete.")


class YamlRepairOutput(BaseModel):
    rule_yaml: str = Field(description="The corrected YAML document: `rules:` with exactly one rule.")


class CweClassOutput(BaseModel):
    cwe: str = Field(description="The single best CWE id for the weakness, e.g. 'CWE-639'.")
    rationale: str = Field(description="One sentence.")


class SanitizerOutput(BaseModel):
    feasible: bool = Field(
        description="True only if one first-party function on these flows really neutralises the input."
    )
    reasoning: str
    function_name: str = Field("", description="Simple name of the sanitizing function.")
    fully_qualified_name: str = Field(
        "", description="Snyk Rule Extension FQN for the language, e.g. 'security.index.escapeSql'."
    )
    defined_in: str = Field("", description="Repository-relative path of the file that defines the function.")
    sanitizer_type: Literal[
        "flows_through_sanitizer", "if_true_sanitizer", "if_false_sanitizer", "any_usage_sanitizer"
    ] = "flows_through_sanitizer"
    rule_keys: list[str] = Field(default_factory=list, description="Snyk rule keys, e.g. ['Sqli'].")
    clears: list[int] = Field(default_factory=list, description="Indexes of the findings this sanitizer clears.")


class JudgeOutput(BaseModel):
    decision: Literal["approve", "reject"]
    posture_impact: Literal["improves", "neutral", "degrades"]
    overfitting_risk: Literal["low", "medium", "high"]
    generalizes: bool = Field(description="Would the rule behave correctly on code other than this repo?")
    concerns: list[str]
    rationale: str


ProposalRecord.model_rebuild()
