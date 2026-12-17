"""OPA policy evaluation.

Every accept/reject decision in the loop goes through Rego in ``policy/``. Python
gathers facts; OPA decides. Each query returns ``{"allow": bool, "reasons": [...]}``
(or a loop decision), and every evaluation is appended to a decision log for audit.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PolicyError(RuntimeError):
    pass


def _digest(d: Path) -> str:
    """sha256 over every policy file, so a run records exactly which policy decided it."""
    h = hashlib.sha256()
    for f in sorted(p for p in d.rglob("*") if p.is_file() and p.suffix in (".rego", ".json")):
        h.update(f.relative_to(d).as_posix().encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


@dataclass
class PolicyEngine:
    policy_dir: Path
    opa_bin: str = "opa"
    overrides: dict[str, Any] = field(default_factory=dict)
    decision_log: Path | None = None

    snapshot_to: Path | None = None  # copy policy here at start so a run can't see mid-run edits

    def __post_init__(self) -> None:
        self.digest = _digest(self.policy_dir)
        if self.snapshot_to is not None:
            if self.snapshot_to.exists():
                shutil.rmtree(self.snapshot_to)
            shutil.copytree(self.policy_dir, self.snapshot_to)
            self.policy_dir = self.snapshot_to
        self._overrides_file: Path | None = None
        if self.overrides:
            fd, name = tempfile.mkstemp(suffix=".json", prefix="ouroborosast-overrides-")
            with open(fd, "w") as fh:
                json.dump({"ouroborosast": {"overrides": self.overrides}}, fh)
            self._overrides_file = Path(name)

    def evaluate(self, query: str, input_doc: dict[str, Any]) -> Any:
        exe = shutil.which(self.opa_bin) or self.opa_bin
        cmd = [exe, "eval", "--format", "json", "--stdin-input", "--data", str(self.policy_dir)]
        if self._overrides_file:
            cmd += ["--data", str(self._overrides_file)]
        cmd.append(query)
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list
                cmd, input=json.dumps(input_doc, default=str), capture_output=True, text=True, check=False
            )
        except FileNotFoundError as e:
            raise PolicyError(f"opa binary not found: {self.opa_bin}") from e
        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip()[:500]  # evaluation errors arrive on stdout
            raise PolicyError(f"opa eval {query} failed: {detail}")
        result = json.loads(proc.stdout).get("result") or []
        if not result:
            raise PolicyError(f"policy query {query} is undefined for the given input")
        value = result[0]["expressions"][0]["value"]
        if self.decision_log:
            self.decision_log.parent.mkdir(parents=True, exist_ok=True)
            with self.decision_log.open("a") as fh:
                fh.write(json.dumps({"query": query, "input": input_doc, "result": value}, default=str) + "\n")
        return value

    # Convenience wrappers -----------------------------------------------------------
    def triage(self, input_doc: dict[str, Any]) -> str:
        return str(self.evaluate("data.ouroborosast.triage.classification", input_doc))

    def rule_change(self, input_doc: dict[str, Any]) -> dict[str, Any]:
        return dict(self.evaluate("data.ouroborosast.rule_change.decision", input_doc))

    def new_rule(self, input_doc: dict[str, Any]) -> dict[str, Any]:
        return dict(self.evaluate("data.ouroborosast.new_rule.decision", input_doc))

    def loop(self, input_doc: dict[str, Any]) -> dict[str, Any]:
        return dict(self.evaluate("data.ouroborosast.loop.decision", input_doc))

    def classifications(self, records: list[dict[str, Any]]) -> dict[str, str]:
        if not records:
            return {}
        return dict(self.evaluate("data.ouroborosast.triage.classifications", {"records": records}))

    def eligible(self, records: list[dict[str, Any]]) -> set[str]:
        if not records:
            return set()
        return set(self.evaluate("data.ouroborosast.triage.eligible", {"records": records}))

    def suppressions(self, records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return dict(self.evaluate("data.ouroborosast.suppression.decisions", {"records": records}))

    def threshold(self, name: str) -> Any:
        return self.evaluate(f"data.ouroborosast.common.thresholds.{name}", {})

    def snyk_sanitizer(self, input_doc: dict[str, Any]) -> dict[str, Any]:
        return dict(self.evaluate("data.ouroborosast.snyk_sanitizer.decision", input_doc))

    def gate(self, input_doc: dict[str, Any]) -> dict[str, Any]:
        return dict(self.evaluate("data.ouroborosast.gate.decision", input_doc))
