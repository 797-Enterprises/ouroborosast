"""The scanners the harness can tune, behind one interface.

The loop runs the same steps for every engine: scan, triage, tune noisy rules, author rules
for misses, validate, judge, OPA. What differs between OpenGrep and CodeQL is how a rule is
loaded, run, tested and described to the model, and that is all an engine provides.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from . import codeql as cq
from . import prompts
from .config import HarnessConfig
from .models import (
    Candidate,
    Finding,
    QueryAuthorOutput,
    QueryTuneOutput,
    RuleAuthorOutput,
    RuleTuneOutput,
    ValidationReport,
)
from .opengrep import OpenGrep
from .rules import RuleEntry, Ruleset, new_rule_facts, parse_single_rule
from .sarif import load_findings
from .validation import Validator


@dataclass(frozen=True)
class PromptKit:
    """How rules of one engine are put to the model. ``task`` suffixes keep usage reports apart."""

    triage: str = prompts.TRIAGE
    tune: str = prompts.TUNE
    author: str = prompts.AUTHOR
    judge: str = prompts.JUDGE
    fence: str = "yaml"
    rule_file: str = "yaml"
    suffix: str = ""
    tune_schema: type[RuleTuneOutput] = RuleTuneOutput
    author_schema: type[RuleAuthorOutput] = RuleAuthorOutput


OPENGREP_KIT = PromptKit()
CODEQL_KIT = PromptKit(
    triage=prompts.TRIAGE_CODEQL,
    tune=prompts.TUNE_CODEQL,
    author=prompts.AUTHOR_CODEQL,
    judge=prompts.JUDGE_CODEQL,
    fence="ql",
    rule_file="ql",
    suffix=":codeql",
    tune_schema=QueryTuneOutput,
    author_schema=QueryAuthorOutput,
)


class RuleValidator(Protocol):
    def tune(
        self, qid: str, current: dict[str, Any], rule_yaml: str, test_code: str, test_ext: str,
        upstream_test: Path | None, previous: list[Finding], fp_keys: set[str],
    ) -> tuple[dict[str, Any] | None, ValidationReport, list[Finding]]: ...  # fmt: skip

    def new_rule(
        self, rule_yaml: str, test_code: str, test_ext: str, targets: list[Candidate]
    ) -> tuple[dict[str, Any] | None, ValidationReport, list[Finding], list[Finding]]: ...


class Engine(Protocol):
    name: str
    label: str
    kit: PromptKit

    def prepare(self) -> str: ...
    def load(self) -> Ruleset: ...
    def scan(self, ruleset: Ruleset, out: Path) -> tuple[Path, list[Finding]]: ...
    def validator(self) -> RuleValidator: ...
    def facts(self, rule: dict[str, Any]) -> dict[str, object]: ...
    def errors(self, text: str) -> list[str]: ...
    def upstream_text(self, entry: RuleEntry) -> str | None: ...
    def context(self, rule: dict[str, Any]) -> str: ...


@dataclass
class OpenGrepEngine:
    cfg: Callable[[], HarnessConfig]
    og: OpenGrep
    name: str = "opengrep"
    label: str = "OpenGrep"
    kit: PromptKit = OPENGREP_KIT

    def prepare(self) -> str:
        return ""

    def load(self) -> Ruleset:
        return Ruleset.load(self.cfg().rules_dir, self.cfg().rule_categories)

    def scan(self, ruleset: Ruleset, out: Path) -> tuple[Path, list[Finding]]:
        cfg = self.cfg()
        effective = ruleset.materialise(cfg.work_dir / "effective", cfg.rule_path_excludes)
        sarif = self.og.scan([effective], cfg.target.resolve(), out / "opengrep.sarif", cfg.exclude)
        return sarif, load_findings(sarif, ruleset.ids)

    def validator(self) -> Validator:
        cfg = self.cfg()
        return Validator(self.og, cfg.target.resolve(), cfg.exclude, cfg.match_line_tolerance)

    def facts(self, rule: dict[str, Any]) -> dict[str, object]:
        return new_rule_facts(rule)

    def errors(self, text: str) -> list[str]:
        """YAML syntax errors, the only kind a repair pass may fix."""
        _, errors = parse_single_rule(text)
        return errors[:1] if errors and errors[0].startswith("YAML parse error") else []

    def upstream_text(self, entry: RuleEntry) -> str | None:
        return entry.upstream_test.read_text(errors="replace") if entry.upstream_test else None

    def context(self, rule: dict[str, Any]) -> str:
        return ""


@dataclass
class CodeQLEngine:
    cfg: Callable[[], HarnessConfig]
    name: str = "codeql"
    label: str = "CodeQL"
    kit: PromptKit = CODEQL_KIT
    cli: cq.CodeQL = field(init=False)
    _state: tuple[Path, dict[str, Any]] | None = None  # database, and the unmodified suite's SARIF
    _tests: dict[str, Path] | None = None
    _validator: cq.QueryValidator | None = None

    def __post_init__(self) -> None:
        c = self.cfg()
        self.cli = cq.CodeQL(
            binary=c.codeql_bin, language=c.codeql_language, suite=c.codeql_suite, license=c.codeql_license,
            timeout_s=c.codeql_timeout_s, threads=c.codeql_threads, ram_mb=c.codeql_ram_mb,
        )  # fmt: skip

    @property
    def work(self) -> Path:
        return self.cfg().work_dir / "codeql"

    def prepare(self) -> str:
        """Build the database and analyse the baseline suite. Runs before any model call, so a
        missing CLI, an unset licence or code that won't extract stops the run while it is free."""
        cfg = self.cfg()
        self.cli.check_license()
        version = self.cli.version()
        if cfg.codeql_db is not None:
            if not cfg.codeql_db.is_dir():
                raise cq.CodeQLError(f"no CodeQL database at {cfg.codeql_db}")
            self._state = cfg.codeql_db, cq.read_sarif(cfg.codeql_sarif)
            return f"CodeQL {version}: using the {cfg.codeql_language} database and baseline results provided"
        db = self.cli.create_db(cfg.target, self.work / "db", cfg.exclude)
        self._state = db, self.cli.analyze(db, [self.cli.suite_spec], self.work / "baseline.sarif")
        return f"CodeQL {version}: {cfg.codeql_language} database built, {cfg.codeql_suite} suite analysed"

    def _ready(self) -> tuple[Path, dict[str, Any]]:
        if self._state is None:
            self.prepare()
        if self._state is None:  # pragma: no cover - prepare() sets it or raises
            raise cq.CodeQLError("database was not prepared")
        return self._state

    def load(self) -> cq.QuerySet:
        cfg = self.cfg()
        if self._tests is None:
            self._tests = cq.upstream_tests(cfg.codeql_tests_dir) if cfg.codeql_tests_dir.is_dir() else {}
        return cq.QuerySet.load_queries(
            cfg.codeql_rules_dir, cfg.codeql_language, self.cli.baseline_queries(), self._tests
        )

    def scan(self, ruleset: Ruleset, out: Path) -> tuple[Path, list[Finding]]:
        db, baseline = self._ready()
        own = [e for e in ruleset.entries.values() if e.origin != "baseline"]
        docs = [json.loads(json.dumps(baseline))]  # merge_sarif edits in place
        if own:
            queries = self.cli.write_pack(self.work / "effective", [str(e.rule["ql"]) for e in own])
            docs.append(self.cli.analyze(db, queries, self.work / "own.sarif"))
        return self._findings(docs, {e.qid for e in own}, ruleset, out)

    def gate(self, ruleset: Ruleset, out: Path) -> tuple[Path, list[Finding]]:
        """Like ``scan``, from results that already include the tuned queries when those are provided."""
        cfg = self.cfg()
        if cfg.codeql_sarif is None:
            return self.scan(ruleset, out)
        self.cli.check_license()
        doc = cq.read_sarif(cfg.codeql_sarif)
        ran = {
            r.get("id")
            for run in doc.get("runs", [])
            for c in (run["tool"].get("driver", {}), *(run["tool"].get("extensions") or []))
            for r in c.get("rules") or []
        }
        if missing := sorted(set(ruleset.ids) - ran):  # fail closed: a query that did not run found nothing
            raise cq.CodeQLError(
                f"{len(missing)} queries missing from {cfg.codeql_sarif.name}: {', '.join(missing[:5])}"
            )
        return self._findings([doc], set(), ruleset, out)

    def _findings(
        self, docs: list[dict[str, Any]], replaced: set[str], ruleset: Ruleset, out: Path
    ) -> tuple[Path, list[Finding]]:
        cfg = self.cfg()
        merged = cq.merge_sarif(docs, cfg.target.resolve(), replaced, cfg.exclude, cfg.rule_path_excludes)
        sarif = out / "codeql.sarif"
        sarif.parent.mkdir(parents=True, exist_ok=True)
        sarif.write_text(json.dumps(merged, indent=1), encoding="utf-8")
        findings = [f.model_copy(update={"source": "codeql"}) for f in load_findings(sarif, ruleset.ids)]
        return sarif, findings

    def validator(self) -> cq.QueryValidator:
        if self._validator is None:
            cfg = self.cfg()
            db, _ = self._ready()
            self._validator = cq.QueryValidator(
                self.cli, cfg.target.resolve(), db, self.work, cfg.exclude, cfg.rule_path_excludes,
                cfg.match_line_tolerance,
                {q: e.baseline_rule or e.rule for q, e in self.load().entries.items() if e.origin != "custom"},
            )  # fmt: skip
        return self._validator

    def facts(self, rule: dict[str, Any]) -> dict[str, object]:
        return cq.new_query_facts(rule)

    def errors(self, text: str) -> list[str]:
        rule, errors = cq.parse_query(text, self.cli.language)
        return errors if rule is None or errors else self.cli.compile_errors(rule["ql"])

    def upstream_text(self, entry: RuleEntry) -> str | None:
        return cq.upstream_test_text(entry.upstream_test) if entry.upstream_test else None

    def context(self, rule: dict[str, Any]) -> str:
        return cq.library_context(str(rule.get("ql", "")), self.cli.library_root())
