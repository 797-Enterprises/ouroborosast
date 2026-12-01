"""Snyk RIFT as the independent review.

RIFT (``snyk rift test --experimental``) is Snyk's agentic code-review scanner. It reports
issues SAST rules rarely reach (IDOR, BOLA, auth logic) as well as classic injection, and
each finding cites several locations. The harness uses it in place of the raw LLM review to
define the false-negative baseline. Every RIFT finding is still verified by a separate LLM
pass before it counts.

Two input formats are accepted, detected by content rather than file extension:
* SARIF 2.1.0 (``--sarif-file-output``);
* RIFT's JSON (``--json-file-output``): ``{"findings": [{title, severity, description,
  locations: [{file_path, from_line, to_line}], fix_plan}]}``.

RIFT findings carry no CWE or confidence. The verifier assigns the CWE, and RIFT findings
enter verification at ``DEFAULT_CONFIDENCE``.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Candidate, Finding, Span
from .source import is_excluded, read_lines

DEFAULT_CONFIDENCE = 0.9  # RIFT validates its own findings; the LLM verifier still has the final word
_SEV = {"critical": "ERROR", "high": "ERROR", "medium": "WARNING", "low": "INFO", "info": "INFO",
        "error": "ERROR", "warning": "WARNING", "note": "INFO", "none": "INFO"}  # fmt: skip
_CWE = re.compile(r"CWE-\d+", re.I)


class RiftError(RuntimeError):
    pass


@dataclass(frozen=True)
class Rift:
    binary: str = "snyk"
    org: str | None = None
    focus: str | None = None
    timeout_s: int = 3600

    def scan(self, target: Path, sarif_out: Path) -> Path:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        exe = shutil.which(self.binary) or self.binary
        cmd = [exe, "rift", "test", "--experimental", f"--sarif-file-output={sarif_out.resolve()}"]
        if self.focus:
            cmd.append(f"--focus={self.focus}")
        if self.org:
            cmd.append(f"--org={self.org}")
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list
                cmd, cwd=target.resolve(), capture_output=True, text=True, timeout=self.timeout_s, check=False
            )
        except FileNotFoundError as e:
            raise RiftError(f"snyk CLI not found: {self.binary}") from e
        if not sarif_out.exists():
            raise RiftError(
                f"snyk rift test produced no output (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-1500:]}"
            )
        return sarif_out


def load(path: Path, root: Path, exclude: Sequence[str]) -> list[Candidate]:
    doc = json.loads(path.read_text())
    raw = list(_from_sarif(doc)) if isinstance(doc, dict) and "runs" in doc else list(_from_json(doc))
    out: list[Candidate] = []
    for title, desc, severity, spans, cwes in raw:
        spans = [s for s in spans if s.path and not is_excluded(Path(s.path), exclude)]
        if not spans:
            continue
        p = spans[0]
        lines = read_lines(root, p.path)
        start = max(1, min(p.start_line, len(lines) or p.start_line))
        end = max(start, min(p.end_line, len(lines) or p.end_line))
        f = Finding(
            rule_id="rift:" + (cwes[0] if cwes else "finding"),
            path=p.path,
            start_line=start,
            end_line=end,
            message=f"{title}: {desc}",
            snippet="\n".join(lines[start - 1 : end]),
            severity=_SEV.get(severity.lower(), "WARNING"),
            cwe=cwes,
            source="llm",
        )
        out.append(
            Candidate(
                finding=f, locations=spans, reviewer="rift", title=title, description=desc,
                confidence=DEFAULT_CONFIDENCE,
            )
        )  # fmt: skip
    return out


def _cwes(*texts: str) -> list[str]:
    return sorted({m.group(0).upper() for t in texts for m in _CWE.finditer(t or "")})


def _from_json(doc: Any) -> Any:
    findings = doc.get("findings", []) if isinstance(doc, dict) else doc
    for x in findings or []:
        spans = [
            Span(path=str(loc.get("file_path", "")), start_line=int(loc.get("from_line", 1)),
                 end_line=int(loc.get("to_line", loc.get("from_line", 1))))
            for loc in x.get("locations", []) or []
        ]  # fmt: skip
        title, desc = str(x.get("title", "")), str(x.get("description", ""))
        yield title, desc, str(x.get("severity", "medium")), spans, _cwes(title, desc, json.dumps(x.get("cwe", "")))


def _from_sarif(doc: dict[str, Any]) -> Any:
    for run in doc.get("runs", []):
        rules = {r.get("id", ""): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for res in run.get("results", []):
            if res.get("suppressions"):
                continue
            rule = rules.get(res.get("ruleId", ""), {})
            spans = []
            for loc in res.get("locations", []) or []:
                phys = loc.get("physicalLocation", {})
                reg = phys.get("region", {})
                start = int(reg.get("startLine", 1))
                spans.append(Span(path=phys.get("artifactLocation", {}).get("uri", ""), start_line=start,
                                  end_line=int(reg.get("endLine", start))))  # fmt: skip
            msg = (res.get("message") or {}).get("text", "")
            title = (rule.get("shortDescription") or {}).get("text") or msg.split(".")[0][:160]
            props = json.dumps(rule.get("properties", {})) + json.dumps(res.get("properties", {}))
            yield title, msg, str(res.get("level", "warning")), spans, _cwes(props, title, msg)
