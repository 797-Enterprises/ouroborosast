from __future__ import annotations

import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from ouroborosast.config import HarnessConfig
from ouroborosast.llm import Usage
from ouroborosast.models import (
    CweClassOutput,
    FindingVerdictOutput,
    JudgeOutput,
    QueryAuthorOutput,
    QueryRepairOutput,
    QueryTuneOutput,
    RuleAuthorOutput,
    RuleTuneOutput,
    SanitizerOutput,
    ScanFindingOutput,
    ScanOutput,
    TriageOutput,
    YamlRepairOutput,
)

FIXTURES = Path(__file__).parent / "fixtures"
TOOLS = Path(__file__).parent.parent / ".tools" / "bin"


def _bin(name: str) -> str | None:
    local = TOOLS / name
    return str(local) if local.exists() else shutil.which(name)


OPENGREP = _bin("opengrep")
OPA = _bin("opa")
needs_opengrep = pytest.mark.skipif(OPENGREP is None, reason="opengrep not installed (run scripts/install-tools.sh)")
CODEQL = shutil.which("codeql")
needs_codeql = pytest.mark.skipif(CODEQL is None, reason="codeql not installed (INSTALL_CODEQL=1)")
needs_opa = pytest.mark.skipif(OPA is None, reason="opa not installed (run scripts/install-tools.sh)")

_FINDING_RE = re.compile(r"^\[(\d+)\] rule=\S+ lines=(\d+)-(\d+)", re.M)
_PATH_RE = re.compile(r'<untrusted_source path="([^"]+)">')


@dataclass
class FakeLLM:
    """Deterministic stand-in for Claude. Behaviour is keyed on task + schema.

    Triage/verify: a finding is a false positive iff its first line calls escapeHtml().
    Scan: reports the XSS sink (already covered) and the exec() sink (a false negative).
    Tune/author/judge: return the proposal from ``tune`` / ``author`` / ``judge``.
    """

    root: Path
    tune: RuleTuneOutput | None = None
    author: RuleAuthorOutput | None = None
    sanitizer: SanitizerOutput | None = None
    repair: str | None = None  # rule_yaml returned by the YAML repair task
    query_tune: QueryTuneOutput | None = None
    query_author: QueryAuthorOutput | None = None
    query_repair: str = ""  # query returned by the CodeQL compile repair task
    judge: Callable[[str], JudgeOutput] = field(
        default=lambda _u: JudgeOutput(
            decision="approve",
            posture_impact="neutral",
            overfitting_risk="low",
            generalizes=True,
            concerns=[],
            rationale="ok",
        )
    )
    calls: list[str] = field(default_factory=list)
    _usage: Usage = field(default_factory=Usage)

    @property
    def usage(self) -> Usage:
        return self._usage

    async def structured(
        self, *, role: str, task: str, system: str, user: str, schema: type[Any], effort: str | None = None
    ) -> Any:
        self.calls.append(task)
        self._usage.add("fake", task, 1, 1)
        out: BaseModel
        if schema is TriageOutput and task.startswith("verify:rift"):
            low = user.lower()
            out = TriageOutput(
                verdicts=[
                    FindingVerdictOutput(
                        index=0,
                        verdict="true_positive",
                        confidence=0.95,
                        rationale="confirmed across the cited locations",
                        cwe="CWE-78" if "command" in low else "CWE-79",
                        sanitization_found="no",
                        attack_feasible="yes",
                        evidence_level="strong",
                    )
                ]
            )
        elif schema is TriageOutput:
            path = _PATH_RE.search(user)
            lines = (self.root / path.group(1)).read_text().splitlines() if path else []
            verdicts = []
            for m in _FINDING_RE.finditer(user):
                text = lines[int(m.group(2)) - 1] if lines else ""
                fp = "escapeHtml(" in text
                verdicts.append(
                    FindingVerdictOutput(
                        index=int(m.group(1)),
                        verdict="false_positive" if fp else "true_positive",
                        confidence=0.95,
                        rationale="escaped" if fp else "unescaped request data reaches the sink",
                        fp_reason="sanitized_or_encoded" if fp else None,
                        cwe="CWE-79" if "send" in text else "CWE-78",
                        sanitization_found="yes" if fp else "no",
                        attack_feasible="unsure" if fp else "yes",
                        evidence_level="strong",
                    )
                )
            out = TriageOutput(verdicts=verdicts)
        elif schema is ScanOutput:
            findings = []
            if 'path="app.js"' in user:
                findings = [
                    ScanFindingOutput(
                        title="Reflected XSS",
                        cwe="CWE-79",
                        severity="ERROR",
                        start_line=15,
                        end_line=15,
                        description="req.query.name concatenated into HTML",
                        confidence=0.9,
                    ),
                    ScanFindingOutput(
                        title="OS command injection",
                        cwe="CWE-78",
                        severity="ERROR",
                        start_line=19,
                        end_line=19,
                        description="req.query.host concatenated into exec()",
                        confidence=0.95,
                    ),
                ]
            out = ScanOutput(findings=findings)
        elif schema is QueryTuneOutput:
            out = self.query_tune or QueryTuneOutput(can_tune=False, reasoning="no fixture")
        elif schema is QueryAuthorOutput:
            out = self.query_author or QueryAuthorOutput(feasible=False, feasibility_reasoning="no fixture")
        elif schema is QueryRepairOutput:
            out = QueryRepairOutput(query=self.query_repair)
        elif schema is RuleTuneOutput:
            out = self.tune or RuleTuneOutput(can_tune=False, reasoning="no fixture")
        elif schema is RuleAuthorOutput:
            out = self.author or RuleAuthorOutput(feasible=False, feasibility_reasoning="no fixture")
        elif schema is CweClassOutput:
            out = CweClassOutput(cwe="CWE-78" if "command" in user.lower() else "CWE-79", rationale="by title")
        elif schema is SanitizerOutput:
            out = self.sanitizer or SanitizerOutput(feasible=False, reasoning="no fixture")
        elif schema is YamlRepairOutput:
            out = YamlRepairOutput(rule_yaml=self.repair or "")
        elif schema is JudgeOutput:
            out = self.judge(user)
        else:  # pragma: no cover
            raise AssertionError(f"unexpected schema {schema}")
        return out


def proposal(kind: str) -> tuple[str, str]:
    d = FIXTURES / "proposals" / kind
    return (d / "rule.yaml").read_text(), (d / "rule.js").read_text()


@pytest.fixture(autouse=True)
def _hermetic_config(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let the repo's own ouroborosast.toml (scanners, targets) leak into a test."""
    empty = tmp_path_factory.mktemp("cfg") / "empty.toml"
    empty.write_text("")
    monkeypatch.setenv("OUROBOROSAST_CONFIG", str(empty))


@pytest.fixture
def workspace(tmp_path: Path) -> HarnessConfig:
    """A self-contained harness workspace: fixture project + fixture baseline rules."""
    project = tmp_path / "project"
    shutil.copytree(FIXTURES / "project", project)
    rules = tmp_path / "rules"
    shutil.copytree(FIXTURES / "rules", rules)
    return HarnessConfig(
        target=project,
        rules_dir=rules,
        policy_dir=Path(__file__).parent.parent / "policy",
        work_dir=tmp_path / ".ouroborosast",
        opengrep_bin=OPENGREP or "opengrep",
        opa_bin=OPA or "opa",
        max_iterations=3,
        context_lines=10,
        fetch_baseline=False,
        scanners=["opengrep"],  # hermetic: never read scanners from the repo's ouroborosast.toml
    )


def snyk_sarif(results: list[tuple[str, int, list[int]]]) -> dict[str, Any]:
    """Minimal Snyk Code SARIF in the CLI's real shape: (ruleId, line, flow lines in app.js)."""
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SnykCode",
                        "rules": [
                            {"id": "javascript/XSS", "shortDescription": {"text": "Cross-site Scripting (XSS)"},
                             "help": {"markdown": "XSS help"}, "properties": {"cwe": ["CWE-79"]}},
                            {"id": "javascript/HardcodedSecret", "shortDescription": {"text": "Hardcoded secret"},
                             "properties": {"cwe": ["CWE-547"]}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": rid,
                        "level": "error",
                        "message": {"text": f"{rid} finding"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.js"},
                                                            "region": {"startLine": line, "endLine": line}}}],
                        "codeFlows": [{"threadFlows": [{"locations": [
                            {"location": {"physicalLocation": {"artifactLocation": {"uri": "app.js"},
                                                               "region": {"startLine": n}}}} for n in flow]}]}],
                        **({"suppressions": [{"kind": "external"}]} if rid.endswith("Secret") else {}),
                    }
                    for rid, line, flow in results
                ],
            }
        ],
    }  # fmt: skip


def stub_snyk(tmp: Path, sarif: dict[str, Any]) -> str:
    """A fake `snyk` CLI that writes the given SARIF to --sarif-file-output and exits 1."""
    data = tmp / "snyk-out.json"
    data.write_text(__import__("json").dumps(sarif))
    stub = tmp / "snyk"
    stub.write_text(
        "#!/usr/bin/env python3\nimport shutil, sys\n"
        "out = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--sarif-file-output='))\n"
        f"shutil.copy({str(data)!r}, out)\nsys.exit(1)\n"
    )
    stub.chmod(0o755)
    return str(stub)


def sca_sarif() -> dict[str, Any]:
    """Minimal `snyk test` SARIF in the CLI's real shape: one critical, one high, one medium."""

    def rule(rid: str, sev: str, title: str, cwe: str, cvss: float) -> dict[str, Any]:
        return {"id": rid, "shortDescription": {"text": f"{sev} severity - {title}"},
                "properties": {"tags": ["security", cwe, "npm"], "cvssv3_baseScore": cvss}}  # fmt: skip

    def result(rid: str, level: str, pkg: str, fix: str | None) -> dict[str, Any]:
        r: dict[str, Any] = {
            "ruleId": rid, "level": level, "message": {"text": f"vulnerable {pkg}"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": "package.json"}, "region": {"startLine": 1}},
                "logicalLocations": [{"fullyQualifiedName": pkg}],
            }],
        }  # fmt: skip
        if fix:
            r["fixes"] = [{"description": {"text": fix}}]
        return r

    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Snyk Open Source", "rules": [
                rule("SNYK-JS-LODASH-1", "Critical", "Prototype Pollution in lodash", "CWE-1321", 9.8),
                rule("SNYK-JS-ADMZIP-1", "High", "Directory Traversal in adm-zip", "CWE-22", 7.4),
                rule("SNYK-JS-MS-1", "Medium", "ReDoS in ms", "CWE-1333", 5.3),
            ]}},
            "results": [
                result("SNYK-JS-LODASH-1", "error", "lodash@4.17.4", "Upgrade to lodash@4.17.21"),
                result("SNYK-JS-ADMZIP-1", "error", "adm-zip@0.4.7", "Upgrade to adm-zip@0.5.2"),
                result("SNYK-JS-MS-1", "warning", "ms@0.7.1", None),
            ],
        }],
    }  # fmt: skip


def stub_snyk_test(tmp: Path, sarif: dict[str, Any] | None, rc: int = 1) -> str:
    """A fake `snyk` whose `test` writes SARIF (when given) and exits with ``rc``."""
    data = tmp / "sca-out.json"
    data.write_text(__import__("json").dumps(sarif or {}))
    stub = tmp / "snyk-sca"
    write = "" if sarif is None else f"shutil.copy({str(data)!r}, out)\n"
    stub.write_text(
        "#!/usr/bin/env python3\nimport shutil, sys\n"
        "out = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--sarif-file-output='))\n"
        f"{write}print('stub snyk test')\nsys.exit({rc})\n"
    )
    stub.chmod(0o755)
    return str(stub)


def stub_query(qid: str, match: str, unless: str = "", cwe: str = "079", extra: str = "") -> str:
    """A query the stub CLI can run: alerts on lines matching ``match`` but not ``unless``."""
    narrow = f'predicate unless() {{ "{unless}" }}\n' if unless else ""
    return (
        f"/**\n * @name Query {qid}\n * @description Finds it.\n * @kind problem\n * @problem.severity error\n"
        f" * @security-severity 7.8\n * @id {qid}\n * @tags security\n *       external/cwe/cwe-{cwe}\n */\n"
        f'import javascript\npredicate match() {{ "{match}" }}\n{narrow}{extra}'
    )


_STUB_CODEQL = '''#!/usr/bin/env python3
"""Stands in for the CodeQL CLI: same arguments and SARIF shape, regex matching instead of QL."""
import json, pathlib, re, sys
from urllib.parse import quote

BASE = pathlib.Path(__file__).parent / "codeql" / "javascript-queries" / "1.0.0"
args = sys.argv[1:]
opt = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in args if a.startswith("--") and "=" in a}
pos = [a for a in args if not a.startswith("--")]
with open(pathlib.Path(__file__).parent / "calls.txt", "a") as fh:
    fh.write(" ".join(pos[:2]) + "\\n")


def queries(spec):
    p = pathlib.Path(spec)
    if spec.startswith("codeql/"):
        return sorted(BASE.rglob("*.ql"))
    return [p] if p.is_file() else sorted(p.rglob("*.ql"))


if pos[0] == "version":
    print("9.9.9")
elif pos[:2] == ["resolve", "queries"]:
    print(json.dumps([str(q) for q in queries(pos[2])]))
elif pos[:2] == ["database", "create"]:
    db = pathlib.Path(pos[2])
    db.mkdir(parents=True, exist_ok=True)
    (db / "root").write_text(opt["--source-root"])
elif pos[:2] == ["query", "compile"]:
    msg = {"severity": "ERROR", "message": "BROKEN cannot be resolved", "position": {"line": 12, "column": 1}}
    bad = {q: "BROKEN" in pathlib.Path(q).read_text() for q in pos[2:]}
    print(json.dumps([{"query": q, "success": not b, "messages": [msg] if b else []} for q, b in bad.items()]))
    sys.exit(2 if any(bad.values()) else 0)
elif pos[:2] == ["database", "analyze"]:
    root = pathlib.Path((pathlib.Path(pos[2]) / "root").read_text())
    rules, results = [], []
    for q in [q for s in pos[3:] for q in queries(s)]:
        text = q.read_text()
        rid = re.search(r"@id (\\S+)", text).group(1)
        tags = ["security", *re.findall(r"external/cwe/cwe-\\d+", text)]
        rules.append({"id": rid, "defaultConfiguration": {"level": "error"}, "properties": {"tags": tags}})
        want = re.search(r'match\\(\\) { "(.*)" }', text).group(1)
        unless = re.search(r'unless\\(\\) { "(.*)" }', text)
        for f in sorted(root.rglob("*.js")):
            for n, line in enumerate(f.read_text().splitlines(), 1):
                if re.search(want, line) and not (unless and re.search(unless.group(1), line)):
                    art = {"uri": quote(str(f.relative_to(root))), "uriBaseId": "%SRCROOT%", "index": 0}
                    results.append({"ruleId": rid, "ruleIndex": len(rules) - 1, "message": {"text": "found"},
                                    "locations": [{"physicalLocation": {"artifactLocation": art,
                                                                        "region": {"startLine": n}}}]})
    doc = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": rules}}, "results": results}]}
    pathlib.Path(opt["--output"]).write_text(json.dumps(doc))
'''


def stub_codeql(tmp: Path, baseline: dict[str, str]) -> str:
    """Install the stub with ``baseline`` queries ({path under Security/: text})."""
    for rel, text in baseline.items():
        q = tmp / "codeql" / "javascript-queries" / "1.0.0" / "Security" / rel
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_text(text)
    stub = tmp / "codeql-cli"
    stub.write_text(_STUB_CODEQL)
    stub.chmod(0o755)
    return str(stub)
