"""SARIF 2.1.0 ingestion and annotated re-emission.

Only the subset of SARIF that OpenGrep emits and GitHub code scanning consumes is
modelled. Unknown properties are preserved on re-emit because the original document is
edited in place rather than rebuilt.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .models import Finding, TriageRecord

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def resolve_rule_id(check_id: str, known_ids: Iterable[str]) -> str:
    """OpenGrep prefixes rule ids with the dotted config path; map back to the bare id."""
    best = ""
    for rid in known_ids:
        if (check_id == rid or check_id.endswith("." + rid)) and len(rid) > len(best):
            best = rid
    return best or check_id.rsplit(".", 1)[-1]


def _rule_index(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = run.get("tool", {}).get("driver", {}).get("rules", []) or []
    return {r.get("id", ""): r for r in rules}


def _cwes(rule: dict[str, Any]) -> list[str]:
    props = rule.get("properties", {}) or {}
    tags = props.get("tags", []) or []
    # CodeQL zero-pads its tags (external/cwe/cwe-079); policy compares plain numbers.
    found = {f"CWE-{int(m.group(1))}" for t in tags for m in _CWE_RE.finditer(str(t))}
    return sorted(found)


def fingerprint(rule_id: str, path: str, snippet: str, occurrence: int) -> str:
    """Suppression identity for a finding.

    Built from the qualified rule id, the file path and the matched code with whitespace
    collapsed, plus the occurrence index among identical matches in the same file. Line
    numbers are deliberately left out, so a suppression survives code moving within the
    file. It stops matching when the matched code changes, which forces a re-triage.
    OpenGrep's own ``matchBasedId`` is not used because it embeds the config path.
    """
    norm = " ".join(snippet.split())
    raw = f"v1|{rule_id}|{path}|{norm}|{occurrence}"
    return "fp1:" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def assign_fingerprints(findings: list[Finding]) -> None:
    seen: dict[tuple[str, str, str], int] = {}
    for f in sorted(findings, key=lambda f: (f.path, f.start_line, f.rule_id)):
        k = (f.rule_id, f.path, " ".join(f.snippet.split()))
        n = seen.get(k, 0)
        seen[k] = n + 1
        f.fingerprint = fingerprint(f.rule_id, f.path, f.snippet, n)


def flow_steps(res: dict[str, Any], limit: int = 40) -> list[str]:
    """Taint path of a SARIF result as ``path:line`` steps (OpenGrep --dataflow-traces, Snyk Code)."""
    steps: list[str] = []
    for cf in res.get("codeFlows", [])[:1]:
        for tf in cf.get("threadFlows", [])[:1]:
            for loc in tf.get("locations", []) or tf.get("threadFlowLocations", []):
                phys = (loc.get("location") or loc).get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                line = (phys.get("region") or {}).get("startLine")
                step = f"{uri}:{line}"
                if uri and line and (not steps or steps[-1] != step):
                    steps.append(step)
                if len(steps) >= limit:
                    return steps
    return steps


def load_findings(sarif_path: Path, known_ids: Iterable[str]) -> list[Finding]:
    doc = json.loads(sarif_path.read_text())
    known = list(known_ids)
    findings: list[Finding] = []
    for run in doc.get("runs", []):
        rules = _rule_index(run)
        for res in run.get("results", []):
            check_id = res.get("ruleId", "")
            rule = rules.get(check_id, {})
            for loc in res.get("locations", [])[:1]:
                phys = loc.get("physicalLocation", {})
                region = phys.get("region", {})
                start = int(region.get("startLine", 1))
                findings.append(
                    Finding(
                        rule_id=resolve_rule_id(check_id, known),
                        path=phys.get("artifactLocation", {}).get("uri", ""),
                        start_line=start,
                        end_line=int(region.get("endLine", start)),
                        message=res.get("message", {}).get("text", ""),
                        snippet=(region.get("snippet") or {}).get("text", ""),
                        severity=str(
                            res.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
                        ).upper(),
                        cwe=_cwes(rule),
                        flow=flow_steps(res),
                    )
                )
    assign_fingerprints(findings)
    return findings


def annotate(
    sarif_path: Path,
    out_path: Path,
    findings: list[Finding],
    triage: dict[str, TriageRecord],
    known_ids: Iterable[str],
) -> None:
    """Write a copy of the SARIF with triage verdicts attached.

    Only findings covered by an approved ledger entry get a SARIF ``suppressions`` entry.
    Code scanning does not act on it (the alert still opens); ``ouroborosast dismiss-alerts``
    dismisses those alerts through the API after upload. An LLM false-positive
    verdict on its own is an annotation, not a suppression. Every result gets
    ``properties.ouroborosast`` with verdict, confidence, rationale and fingerprint.
    """
    doc = json.loads(sarif_path.read_text())
    known = list(known_ids)
    by_loc = {(f.rule_id, f.path, f.start_line, f.snippet): f.key for f in findings}
    fps = {f.key: f.fingerprint for f in findings}
    for run in copy.copy(doc.get("runs", [])):
        # OpenGrep derives check_id from the config path, which in CI includes the runner's
        # action directory and the harness commit. Publish the stable qualified id instead,
        # or code scanning would close and reopen every alert on each harness upgrade.
        for rule in run.get("tool", {}).get("driver", {}).get("rules", []) or []:
            if "id" in rule:
                rule["id"] = resolve_rule_id(str(rule["id"]), known)
        for res in run.get("results", []):
            res["ruleId"] = resolve_rule_id(res.get("ruleId", ""), known)
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            region = loc.get("region", {})
            k = by_loc.get(
                (
                    res["ruleId"],
                    loc.get("artifactLocation", {}).get("uri", ""),
                    int(region.get("startLine", 1)),
                    (region.get("snippet") or {}).get("text", ""),
                )
            )
            t = triage.get(k) if k else None
            if t is None:
                continue
            props = res.setdefault("properties", {})
            props["ouroborosast"] = {
                "verdict": t.verdict,
                "classification": t.classification,
                "confidence": t.confidence,
                "rationale": t.rationale,
                "fp_reason": t.fp_reason,
                "fingerprint": fps.get(k or ""),
            }
            if t.suppressed_by:
                props["ouroborosast"]["suppressed_by"] = t.suppressed_by
                res["suppressions"] = [
                    {
                        "kind": "external",
                        "status": "accepted",
                        "justification": f"{t.suppressed_by}: {t.rationale}"[:1000],
                    }
                ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2))
