"""Thin, typed wrapper around the OpenGrep CLI (scan / test / validate)."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .models import TestOutcome

log = logging.getLogger(__name__)


class OpenGrepError(RuntimeError):
    pass


@dataclass(frozen=True)
class OpenGrep:
    binary: str = "opengrep"
    timeout_s: int = 600

    def _run(self, args: Sequence[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        exe = shutil.which(self.binary) or self.binary
        cmd = [exe, *args]
        log.debug("exec %s (cwd=%s)", " ".join(cmd), cwd)
        try:
            return subprocess.run(  # noqa: S603 - fixed binary, argv list, no shell
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
                env=_quiet_env(),
            )
        except FileNotFoundError as e:
            raise OpenGrepError(f"opengrep binary not found: {self.binary}") from e

    def version(self) -> str:
        return self._run(["--version"]).stdout.strip()

    def scan(
        self,
        configs: Sequence[Path],
        target: Path,
        sarif_out: Path,
        exclude: Sequence[str] = (),
    ) -> Path:
        """Scan ``target`` and write SARIF. Paths in the SARIF are relative to ``target``."""
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        # --dataflow-traces adds SARIF codeFlows for taint rules, which triage shows as code.
        args = ["scan", "--quiet", "--dataflow-traces"]
        for c in configs:
            args += ["--config", str(c.resolve())]
        for e in exclude:
            args += ["--exclude", e]
        args += ["--sarif-output", str(sarif_out.resolve()), "."]
        proc = self._run(args, cwd=target.resolve())
        # Exit 0 = no findings, 1 = findings; anything else is a real failure.
        if proc.returncode not in (0, 1) or not sarif_out.exists():
            raise OpenGrepError(f"scan failed (rc={proc.returncode}): {proc.stderr[-2000:]}")
        return sarif_out

    def validate(self, rule_file: Path) -> tuple[bool, str]:
        proc = self._run(["validate", str(rule_file.resolve())])
        ok = proc.returncode == 0 and "0 fatal errors" in (proc.stdout + proc.stderr)
        return ok, (proc.stdout + proc.stderr)[-4000:]

    def test(self, rule_file: Path, test_file: Path) -> TestOutcome:
        """Run ``opengrep test`` for one rule + one annotated test file.

        OpenGrep pairs a rule with its test by file stem, and fails to pair stems that
        contain dots (``ouroborosast.foo.yaml`` reports "missing tests"). Saved rules are
        named by qualified id, so the pair is always staged in a scratch directory as
        ``rule.yaml`` + ``rule.<ext>``.
        """
        with tempfile.TemporaryDirectory(prefix="ouroborosast-test-") as tmp:
            stage = Path(tmp)
            shutil.copyfile(rule_file, stage / "rule.yaml")
            shutil.copyfile(test_file, stage / f"rule{test_file.suffix}")
            proc = self._run(["test", "--json", str(stage)])
        try:
            doc = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return TestOutcome(passed=False, errors=[proc.stderr[-2000:] or "unparseable test output"])
        errors = [str(e) for e in doc.get("config_with_errors", [])]
        errors += [f"no test file paired with {c}" for c in doc.get("config_missing_tests", [])]
        expected: list[int] = []
        reported: list[int] = []
        passed = bool(doc.get("results")) and not errors
        for res in doc.get("results", {}).values():
            for check in res.get("checks", {}).values():
                passed = passed and bool(check.get("passed"))
                errors += [str(e) for e in check.get("errors", [])]
                for m in check.get("matches", {}).values():
                    expected += m.get("expected_lines", [])
                    reported += m.get("reported_lines", [])
        if not expected:
            passed = False
            errors.append("test file has no `ruleid:` annotations")
        return TestOutcome(
            passed=passed, expected_lines=sorted(expected), reported_lines=sorted(reported), errors=errors
        )


def _quiet_env() -> dict[str, str]:
    import os

    env = dict(os.environ)
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    env.setdefault("OPENGREP_SEND_METRICS", "off")
    return env
