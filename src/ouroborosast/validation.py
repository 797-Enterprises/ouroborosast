"""Deterministic validation of rule proposals: schema, OpenGrep validate/test, target replay."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Candidate, Finding, Span, ValidationReport
from .opengrep import OpenGrep, OpenGrepError
from .rules import dump_rule, mutation_facts, normalise_ext, parse_single_rule
from .sarif import load_findings


@dataclass
class Validator:
    og: OpenGrep
    target: Path
    exclude: Sequence[str]
    line_tolerance: int = 3

    def _scratch(self) -> Path:
        return Path(tempfile.mkdtemp(prefix="ouroborosast-val-"))

    def _test(self, rule: dict[str, Any], test_code: str, ext: str, base: Path, name: str) -> Any:
        d = base / name
        d.mkdir()
        rule_file = d / "rule.yaml"
        rule_file.write_text(dump_rule(rule))
        test_file = d / f"rule{normalise_ext(ext)}"
        test_file.write_text(test_code)
        return self.og.test(rule_file, test_file)

    def _replay(self, rule: dict[str, Any], base: Path, qid: str) -> list[Finding]:
        """Scan the target with just this rule; findings carry ``qid`` so keys line up."""
        d = base / "replay"
        d.mkdir()
        rule_file = d / "rule.yaml"
        rule_file.write_text(dump_rule(rule))
        sarif = self.og.scan([rule_file], self.target, base / "replay.sarif", self.exclude)
        return [f.model_copy(update={"rule_id": qid}) for f in load_findings(sarif, [str(rule["id"])])]

    def _common(self, rule_yaml: str) -> tuple[dict[str, Any] | None, ValidationReport, Path]:
        base = self._scratch()
        rule, errors = parse_single_rule(rule_yaml)
        report = ValidationReport(schema_valid=rule is not None and not errors, schema_errors=errors)
        if rule is not None and not errors:
            f = base / "candidate.yaml"
            f.write_text(dump_rule(rule))
            ok, out = self.og.validate(f)
            report.opengrep_valid = ok
            if not ok:
                report.schema_errors.append(out[-1500:])
        return rule, report, base

    def tune(
        self,
        qid: str,
        current: dict[str, Any],
        rule_yaml: str,
        test_code: str,
        test_ext: str,
        upstream_test: Path | None,
        previous: Sequence[Finding],
        fp_keys: set[str],
    ) -> tuple[dict[str, Any] | None, ValidationReport, list[Finding]]:
        rule, report, base = self._common(rule_yaml)
        new_findings: list[Finding] = []
        try:
            if rule is None:
                return None, report, []
            report.mutation = mutation_facts(current, rule)
            if not report.opengrep_valid:
                return rule, report, []
            if upstream_test is not None:
                report.upstream_tests = self._test(
                    rule, upstream_test.read_text(errors="replace"), upstream_test.suffix, base, "upstream"
                )
            report.proposal_tests = self._test(rule, test_code, test_ext, base, "proposal")
            try:
                after = self._replay(rule, base, qid)
            except OpenGrepError as e:
                report.schema_errors.append(f"replay failed: {e}")
                report.opengrep_valid = False
                return rule, report, []
            before_keys = {f.key for f in previous}
            after_keys = {f.key for f in after}
            report.fps_removed = sorted(k for k in fp_keys if k in before_keys and k not in after_keys)
            report.tps_lost = sorted(k for k in before_keys - fp_keys if k not in after_keys)
            new_findings = [f for f in after if f.key not in before_keys]
            report.new_findings = [f.key for f in new_findings]
            return rule, report, new_findings
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def new_rule(
        self, rule_yaml: str, test_code: str, test_ext: str, targets: Sequence[Candidate]
    ) -> tuple[dict[str, Any] | None, ValidationReport, list[Finding], list[Finding]]:
        """Returns (rule, report, hits_on_targets, other_hits)."""
        rule, report, base = self._common(rule_yaml)
        try:
            if rule is None or not report.opengrep_valid:
                return rule, report, [], []
            report.proposal_tests = self._test(rule, test_code, test_ext, base, "proposal")
            try:
                hits = self._replay(rule, base, str(rule["id"]))
            except OpenGrepError as e:
                report.schema_errors.append(f"replay failed: {e}")
                report.opengrep_valid = False
                return rule, report, [], []
            tol = self.line_tolerance
            spans = [
                s
                for c in targets
                for s in (
                    c.locations
                    or [Span(path=c.finding.path, start_line=c.finding.start_line, end_line=c.finding.end_line)]
                )
            ]
            on_target = [
                h
                for h in hits
                if any(
                    h.path == s.path and h.start_line - tol <= s.end_line and s.start_line <= h.end_line + tol
                    for s in spans
                )
            ]
            others = [h for h in hits if h not in on_target]
            report.targeted_hit = bool(on_target)
            report.new_findings = [h.key for h in others]
            return rule, report, on_target, others
        finally:
            shutil.rmtree(base, ignore_errors=True)
