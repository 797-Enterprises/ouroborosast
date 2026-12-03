"""Snyk Code via the Snyk CLI: scan to SARIF, normalise findings, validate sanitizer proposals.

Snyk Code has no custom rules. What the harness can do with it:

* triage its findings with the same LLM + OPA path as OpenGrep;
* measure its coverage against the independent LLM review (misses are then targets for
  OpenGrep custom rules, which *can* be written);
* propose **custom sanitizers** (Snyk Code Rule Extensions) for false positives whose
  taint flow passes through a function that really neutralises the input. Rule
  extensions are Group-wide, Enterprise-only, immutable once published and take up to
  nine hours to apply, so the harness only *proposes* them (``snyk-sanitizers.yaml``);
  a person creates them in Snyk.

The harness respects ignores already recorded in Snyk: suppressed SARIF results are
counted but not triaged.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .models import Finding, JudgeOutput, SanitizerOutput, TriageRecord
from .sarif import assign_fingerprints, flow_steps
from .source import is_excluded, read_lines

log = logging.getLogger(__name__)

PREFIX = "snyk:"
_LEVEL = {"error": "ERROR", "warning": "WARNING", "note": "INFO", "none": "INFO"}


class SnykError(RuntimeError):
    pass


@dataclass(frozen=True)
class SnykCode:
    binary: str = "snyk"
    org: str | None = None
    timeout_s: int = 900

    def scan(self, target: Path, sarif_out: Path) -> Path:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        exe = shutil.which(self.binary) or self.binary
        cmd = [exe, "code", "test", f"--sarif-file-output={sarif_out.resolve()}"]
        if self.org:
            cmd.append(f"--org={self.org}")
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list
                cmd, cwd=target.resolve(), capture_output=True, text=True, timeout=self.timeout_s, check=False
            )
        except FileNotFoundError as e:
            raise SnykError(f"snyk CLI not found: {self.binary}") from e
        # 0 = no issues, 1 = issues found, 3 = no supported files; anything else is a failure
        if proc.returncode == 3:
            sarif_out.write_text(json.dumps({"version": "2.1.0", "runs": []}))
        elif proc.returncode not in (0, 1) or not sarif_out.exists():
            raise SnykError(f"snyk code test failed (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-1500:]}")
        return sarif_out


class SnykScan(BaseModel):
    """Snyk Code results for one run. Snyk rules can't change, so it is scanned once."""

    sarif: Path
    findings: list[Finding]
    triage: dict[str, TriageRecord] = Field(default_factory=dict)
    rules: dict[str, str] = Field(default_factory=dict)  # rule id -> description shown to triage
    ignored_in_snyk: int = 0
    excluded: int = 0
    ignored: list[Finding] = Field(default_factory=list)  # already ignored in Snyk (sanitizer evidence)
    ignored_why: dict[str, str] = Field(default_factory=dict)  # finding key -> Snyk ignore justification


def load(
    sarif_path: Path, root: Path, exclude: Sequence[str]
) -> tuple[list[Finding], dict[str, str], int, int, list[tuple[Finding, str]]]:
    """Returns (open findings, rule descriptions, ignored count, excluded count, ignored findings).

    Ignored findings come back with the justification recorded in Snyk. They are not
    triaged, but they are evidence for custom sanitizers: a pattern of ignores that share a
    sanitising function is exactly what one Rule Extension can replace.
    """
    doc = json.loads(sarif_path.read_text())
    findings: list[Finding] = []
    ignored_findings: list[tuple[Finding, str]] = []
    rules_text: dict[str, str] = {}
    excluded = 0
    for run in doc.get("runs", []):
        rules = {r.get("id", ""): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            phys = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            path = phys.get("artifactLocation", {}).get("uri", "")
            if is_excluded(Path(path), exclude):
                excluded += 1
                continue
            region = phys.get("region", {})
            start = int(region.get("startLine", 1))
            end = int(region.get("endLine", start))
            lines = read_lines(root, path)
            qid = PREFIX + rid
            rules_text[qid] = _rule_text(rule)
            f = Finding(
                rule_id=qid,
                path=path,
                start_line=start,
                end_line=end,
                message=(res.get("message") or {}).get("text", ""),
                # Snyk SARIF carries no snippet; take it from the source so fingerprints
                # mean the same thing for both scanners.
                snippet="\n".join(lines[start - 1 : end]) if lines else "",
                severity=_LEVEL.get(str(res.get("level", "warning")), "WARNING"),
                cwe=[str(c).upper() for c in (rule.get("properties") or {}).get("cwe", [])],
                flow=flow_steps(res),
                external_id=str((res.get("fingerprints") or {}).get("snyk/asset/finding/v1", "")),
            )
            if res.get("suppressions"):
                why = str((res["suppressions"][0] or {}).get("justification", "")) or "ignored in Snyk"
                ignored_findings.append((f, why))
            else:
                findings.append(f)
    assign_fingerprints(findings)
    assign_fingerprints([f for f, _ in ignored_findings])
    return findings, rules_text, len(ignored_findings), excluded, ignored_findings


def _rule_text(rule: dict[str, Any]) -> str:
    short = (rule.get("shortDescription") or {}).get("text", "")
    help_md = (rule.get("help") or {}).get("markdown", "") or (rule.get("help") or {}).get("text", "")
    cwe = ", ".join((rule.get("properties") or {}).get("cwe", []))
    return f"Snyk Code rule {rule.get('id', '')}: {short} ({cwe})\n{help_md[:2500]}"


def rule_key(rule_id: str) -> str:
    """``snyk:php/Sqli`` -> ``Sqli`` (the key Rule Extensions use)."""
    return rule_id.removeprefix(PREFIX).split("/", 1)[-1]


def language(rule_id: str) -> str:
    return rule_id.removeprefix(PREFIX).split("/", 1)[0]


# ---- custom sanitizer proposals ------------------------------------------------------


class SanitizerProposal(BaseModel):
    """One sanitizer candidate: a Snyk Code Rule Extension proposal, or an OpenGrep taint-rule sanitizer."""

    id: str
    scanner: str = "snyk-code"  # "snyk-code" -> snyk-sanitizers.yaml; "opengrep" -> tuned rule override
    rule_id: str = ""
    evidence: str = ""  # "false positives" or "Snyk ignores" or both
    status: str = "proposed"  # never applied by the harness
    fully_qualified_name: str
    function_name: str
    defined_in: str
    type: str  # flows_through_sanitizer | if_true_sanitizer | if_false_sanitizer | any_usage_sanitizer
    rule_keys: list[str]
    language: str
    clears: list[str]  # fingerprints of the Snyk findings it should clear
    clears_locations: list[str]
    reasoning: str
    judge: JudgeOutput | None = None
    decision_reasons: list[str] = Field(default_factory=list)
    accepted: bool = False


class SanitizerChecks(BaseModel):
    exported: bool = True  # Snyk Rule Extensions only resolve public/exported functions
    defined_in_repo: bool
    definition_found: bool
    fqn_ends_with_name: bool
    used_on_flows: bool
    rule_keys_match: bool
    first_party: bool
    errors: list[str] = Field(default_factory=list)


_DEF_PATTERNS = (
    r"function\s+&?{n}\s*\(",  # PHP / JS function declarations
    r"def\s+{n}\s*\(",  # Python / Ruby
    r"\b{n}\s*[:=]\s*(?:async\s*)?(?:function\b|\()",  # JS assigned functions / arrow functions
    r"\b{n}\s*\([^;{{]*\)\s*\{{",  # Java / C# / JS method definitions
)


def check(
    root: Path,
    out: SanitizerOutput,
    covered: Sequence[Finding],
    exclude: Sequence[str],
    require_rule_keys: bool = True,
) -> SanitizerChecks:
    errors: list[str] = []
    name = out.function_name.strip()
    rel = Path(out.defined_in.strip().lstrip("/"))
    inside = bool(name) and ".." not in rel.parts and (root / rel).is_file()
    text = "\n".join(read_lines(root, rel)) if inside else ""
    found = bool(text) and any(re.search(p.format(n=re.escape(name)), text) for p in _DEF_PATTERNS)
    if not inside:
        errors.append(f"{out.defined_in} is not a file in the repository")
    elif not found:
        errors.append(f"no definition of {name} found in {out.defined_in}")
    fqn_ok = bool(name) and re.split(r"[.\\:]+", out.fully_qualified_name.strip())[-1] == name

    def flow_text(f: Finding) -> str:
        files = dict.fromkeys(step.rsplit(":", 1)[0] for step in (f.flow or [f.location]))
        return "\n".join("\n".join(read_lines(root, p)) for p in files)

    used = bool(covered) and all(name in flow_text(f) for f in covered)
    if not used:
        errors.append(f"{name} does not appear on the data flow of every finding it claims to clear")
    keys = {rule_key(f.rule_id) for f in covered}
    # Rule Extensions take the bare key ("XSS"); models often echo the SARIF id ("javascript/XSS").
    out.rule_keys = list(dict.fromkeys(rule_key(k.strip()) for k in out.rule_keys if k.strip()))
    keys_ok = (bool(out.rule_keys) and set(out.rule_keys) <= keys) if require_rule_keys else True
    if not keys_ok:
        errors.append(f"rule keys {out.rule_keys} must be a non-empty subset of {sorted(keys)}")
    first_party = inside and not is_excluded(rel, exclude)
    exported = (not require_rule_keys) or _is_exported(name, rel.suffix.lower(), text)
    if not exported:
        errors.append(f"{name} is not exported/public; Snyk Rule Extensions cannot resolve it")
    return SanitizerChecks(
        exported=exported,
        defined_in_repo=inside,
        definition_found=found,
        fqn_ends_with_name=fqn_ok,
        used_on_flows=used,
        rule_keys_match=keys_ok,
        first_party=first_party,
        errors=errors,
    )


def _is_exported(name: str, suffix: str, text: str) -> bool:
    """Visibility rules from the Rule Extension docs. Languages not listed are assumed public."""
    n = re.escape(name)
    if suffix in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
        pats = (
            rf"\bexport\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*{n}\b",
            rf"\bexport\s+(?:const|let|var)\s+{n}\b",
            rf"\bexport\s*\{{[^}}]*\b{n}\b",
            rf"\b(?:module\.)?exports\.{n}\s*=",
            rf"\bmodule\.exports\s*=\s*\{{[^}}]*\b{n}\b",
            rf"\bmodule\.exports\s*=\s*{n}\b",
        )
        return any(re.search(p, text) for p in pats)
    if suffix == ".py" or suffix == ".dart":
        return not name.startswith("_")
    if suffix == ".rs":
        return bool(re.search(rf"\bpub\s+(?:async\s+)?fn\s+{n}\b", text))
    return True


def save_proposals(path: Path, proposals: list[SanitizerProposal]) -> None:
    existing: dict[str, dict[str, Any]] = {}
    if path.is_file():
        for p in (yaml.safe_load(path.read_text()) or {}).get("sanitizers", []) or []:
            existing[p["id"]] = p
    for p in proposals:
        if p.scanner == "snyk-code" and not p.accepted:
            existing.pop(p.id, None)  # a later run rejected it: drop the stale proposal
        if p.accepted and p.scanner == "snyk-code":
            existing[p.id] = p.model_dump(mode="json", exclude={"judge", "decision_reasons", "accepted", "scanner"}) | {
                "judge_rationale": p.judge.rationale if p.judge else ""
            }
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Proposed Snyk Code custom sanitizers (Rule Extensions), managed by ouroborosast.\n"
        "# Nothing here is applied automatically. Create each in Snyk (Group settings > Snyk Code >\n"
        "# Rule Extensions, or POST /groups/{group_id}/sast/rule_extensions) as a draft, run an\n"
        "# impact test, then publish and assign. Published extensions cannot change their signature.\n"
    )
    path.write_text(header + yaml.safe_dump({"sanitizers": list(existing.values())}, sort_keys=False, width=100))


class IgnoreProposal(BaseModel):
    """A Snyk Code false positive the harness proposes to ignore in Snyk. Never applied here."""

    finding_id: str  # snyk/asset/finding/v1
    rule_id: str
    path: str
    line: int
    ignore_type: str = "not-vulnerable"
    reason: str
    fp_reason: str | None = None
    confidence: float = 0.0
    proposed_at: str
    evidence: str = ""


IGNORES_HEADER = (
    "# Proposed Snyk Code ignores, managed by ouroborosast. Nothing here is applied automatically.\n"
    "# Review each, then ignore it in Snyk (the finding > Ignore > Not vulnerable), or create a\n"
    "# Consistent Ignore through the Policies API: POST /rest/orgs/{org_id}/policies with\n"
    "# action_type: ignore, action.data {ignore_type, reason} and one condition\n"
    "# {field: snyk/asset/finding/v1, operator: includes, value: <finding_id>}.\n"
    "# Entries drop out once the finding shows as ignored in Snyk.\n"
)


def save_ignore_proposals(path: Path, proposals: list[IgnoreProposal], ignored_ids: set[str]) -> bool:
    """Merge ``proposals`` into the file, dropping entries Snyk now reports as ignored. Returns whether it wrote."""
    existing: dict[str, dict[str, Any]] = {}
    if path.is_file():
        for p in (yaml.safe_load(path.read_text()) or {}).get("ignores", []) or []:
            existing[p["finding_id"]] = p
    before = dict(existing)
    for p in proposals:
        existing.setdefault(p.finding_id, p.model_dump(mode="json"))
    for fid in ignored_ids:
        existing.pop(fid, None)
    if existing == before and path.is_file():
        return False
    if not existing and not path.is_file():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    body = sorted(existing.values(), key=lambda e: (e["path"], e["line"]))
    path.write_text(IGNORES_HEADER + yaml.safe_dump({"ignores": body}, sort_keys=False, width=100))
    return True


def annotate(sarif_path: Path, out_path: Path, findings: list[Finding], triage: dict[str, TriageRecord]) -> None:
    """Snyk SARIF with harness verdicts; ledger-approved suppressions become SARIF suppressions."""
    doc = json.loads(sarif_path.read_text())
    by_loc = {(f.rule_id.removeprefix(PREFIX), f.path, f.start_line): f for f in findings}
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            if res.get("suppressions"):
                continue  # already ignored in Snyk
            phys = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            f = by_loc.get(
                (res.get("ruleId", ""), phys.get("artifactLocation", {}).get("uri", ""),
                 int((phys.get("region") or {}).get("startLine", 1)))
            )  # fmt: skip
            t = triage.get(f.key) if f else None
            if f is None or t is None:
                continue
            res.setdefault("properties", {})["ouroborosast"] = {
                "verdict": t.verdict,
                "classification": t.classification,
                "confidence": t.confidence,
                "rationale": t.rationale,
                "fingerprint": f.fingerprint,
                "suppressed_by": t.suppressed_by,
            }
            if t.suppressed_by:
                res["suppressions"] = [
                    {
                        "kind": "external",
                        "status": "accepted",
                        "justification": f"{t.suppressed_by}: {t.rationale}"[:1000],
                    }
                ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2))


# ---- Snyk Open Source (SCA) ----------------------------------------------------------

SCA_PREFIX = "snyk-sca:"
SCA_SARIF_NAME = "snyk-sca-results.sarif"
_SCA_LEVEL = {"critical": "ERROR", "high": "ERROR", "medium": "WARNING", "low": "INFO"}


class ScaIssue(BaseModel):
    """One vulnerable dependency path, as `snyk test` reports it."""

    rule_id: str  # SNYK-JS-LODASH-567746
    severity: str  # critical | high | medium | low
    title: str
    package: str  # name@version
    manifest: str
    fix: str = ""  # "Upgrade to lodash@4.17.21", or "" when no fix exists
    cvss: float | None = None
    cwe: list[str] = Field(default_factory=list)
    finding_key: str = ""  # key of the matching Finding (ledger / gate)


class ScaScan(BaseModel):
    sarif: Path | None
    issues: list[ScaIssue] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    error: str = ""  # set when `snyk test` could not run (no manifest, build tool missing, auth)

    def counts(self) -> dict[str, int]:
        c = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for i in self.issues:
            c[i.severity] = c.get(i.severity, 0) + 1
        return c


@dataclass(frozen=True)
class SnykSCA:
    """`snyk test --sarif-file-output=snyk-sca-results.sarif`, run in the target directory."""

    binary: str = "snyk"
    org: str | None = None
    extra_args: tuple[str, ...] = ()
    timeout_s: int = 900
    env: tuple[tuple[str, str], ...] = ()  # extra environment (e.g. JAVA_HOME for an old Gradle wrapper)

    def scan(self, target: Path, out_dir: Path) -> tuple[Path | None, str]:
        out_dir.mkdir(parents=True, exist_ok=True)
        sarif = (out_dir / SCA_SARIF_NAME).resolve()
        sarif.unlink(missing_ok=True)  # never let a previous run's results pass for this one's
        exe = shutil.which(self.binary) or self.binary
        cmd = [exe, "test", f"--sarif-file-output={sarif}", *self.extra_args]
        if self.org:
            cmd.append(f"--org={self.org}")
        try:
            import os

            env = {**os.environ, **dict(self.env)} if self.env else None
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list
                cmd, cwd=target.resolve(), capture_output=True, text=True, timeout=self.timeout_s, check=False, env=env
            )
        except FileNotFoundError:
            return None, f"snyk CLI not found: {self.binary}"
        except subprocess.TimeoutExpired:
            return None, f"snyk test timed out after {self.timeout_s}s"
        # 0 = no vulns, 1 = vulns found; 2 = failure; 3 = no supported manifest
        if proc.returncode in (0, 1) and sarif.exists():
            return sarif, ""
        tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
        why = "no supported manifest found" if proc.returncode == 3 else f"snyk test failed (rc={proc.returncode})"
        return None, f"{why}: {' '.join(tail)[:400]}"


def load_sca(sarif_path: Path, exclude: Sequence[str]) -> tuple[list[ScaIssue], list[Finding]]:
    doc = json.loads(sarif_path.read_text())
    issues: list[ScaIssue] = []
    findings: list[Finding] = []
    for run in doc.get("runs", []):
        rules = {r.get("id", ""): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for res in run.get("results", []):
            if res.get("suppressions"):
                continue  # already ignored in Snyk
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            loc = (res.get("locations") or [{}])[0]
            manifest = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
            if manifest and is_excluded(Path(manifest), exclude):
                continue
            line = int((loc.get("physicalLocation", {}).get("region") or {}).get("startLine", 1))
            pkg = ((loc.get("logicalLocations") or [{}])[0]).get("fullyQualifiedName", "")
            short = (rule.get("shortDescription") or {}).get("text", "")
            sev = short.split(" ", 1)[0].lower() if short else ""
            if sev not in _SCA_LEVEL:
                sev = {"error": "high", "warning": "medium", "note": "low"}.get(str(res.get("level")), "medium")
            props = rule.get("properties") or {}
            cwes = sorted({m.group(0).upper() for t in props.get("tags", []) for m in re.finditer(r"CWE-\d+", str(t))})
            fix = ((res.get("fixes") or [{}])[0].get("description") or {}).get("text", "")
            cvss = props.get("cvssv3_baseScore")
            f = Finding(
                rule_id=SCA_PREFIX + rid,
                path=manifest,
                start_line=line,
                end_line=line,
                message=f"{short} ({pkg})",
                snippet=f"{rid} {pkg}",  # stable identity: advisory + package@version, not a line
                severity=_SCA_LEVEL[sev],
                cwe=cwes,
            )
            findings.append(f)
            issues.append(
                ScaIssue(
                    rule_id=rid, severity=sev, title=short.split(" - ", 1)[-1] if " - " in short else short,
                    package=pkg, manifest=manifest, fix=fix, cvss=float(cvss) if cvss is not None else None,
                    cwe=cwes,
                )
            )  # fmt: skip
    assign_fingerprints(findings)
    for i, f in zip(issues, findings, strict=True):
        i.finding_key = f.key
    return issues, findings


def annotate_sca(sarif_path: Path, out_path: Path, issues: list[ScaIssue], suppressed: dict[str, str]) -> None:
    """Copy SCA SARIF; results covered by an approved ledger entry get a SARIF suppression."""
    doc = json.loads(sarif_path.read_text())
    by = {(i.rule_id, i.package, i.manifest): i.finding_key for i in issues}
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0]
            key = by.get(
                (res.get("ruleId", ""), ((loc.get("logicalLocations") or [{}])[0]).get("fullyQualifiedName", ""),
                 loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""))
            )  # fmt: skip
            if key and key in suppressed and not res.get("suppressions"):
                res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": suppressed[key]}]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2))
