"""Compare scanners before and after tuning, against one fixed set of labelled issues.

A suite (TOML) names the targets, each pinned to a commit with a truth file. Every engine scans
every target twice: **untuned** (its stock rules) and **tuned** (with the harness's overrides and
new rules). Nothing here calls a model.

Three choices keep the comparison honest:

* **Truth is fixed and shared.** Findings no label covers are never guessed at: they widen the
  reported precision range and are written to a pending file for a person to label. That file
  leaves out which engine reported what, so labels can't favour one.
* **Tuned scores count only on holdout targets.** Rules written while looking at a target will do
  well on it. Targets with ``role = "tuned-on"`` are reported, but apart from the headline.
* **Labels are provisional until a person signs the truth file** (``reviewed_by``).
"""

from __future__ import annotations

import hashlib
import logging
import math
import subprocess
import tomllib
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from . import snyk as snyk_mod
from .config import BaselineRules, HarnessConfig
from .engines import CodeQLEngine, Engine, OpenGrepEngine
from .matching import cwe_num, family
from .models import Finding
from .opengrep import OpenGrep
from .rules import fetch_baseline
from .source import is_excluded

log = logging.getLogger(__name__)

EngineName = Literal["opengrep", "codeql", "snyk-code"]
Variant = Literal["untuned", "tuned"]
LABELS = {"opengrep": "OpenGrep", "codeql": "CodeQL", "snyk-code": "Snyk Code"}

SNYK_TERMS = "https://snyk.io/policies/terms-of-service"


class BenchmarkError(RuntimeError):
    pass


# ---- suite and truth ---------------------------------------------------------------------


class Target(BaseModel):
    name: str
    path: Path | None = Field(None, description="Local checkout. Unset: cloned from `repo` at `commit`.")
    commit: str = Field(description="Labels hold for this commit only; the scan refuses any other.")
    truth: Path
    role: Literal["holdout", "tuned-on"]
    exclude: list[str] = Field(default_factory=list)
    repo: str = ""

    @property
    def root(self) -> Path:
        if self.path is None:
            raise BenchmarkError(f"{self.name}: not checked out")
        return self.path


class Suite(BaseModel):
    name: str
    engines: list[EngineName]
    rules_dir: Path = Field(description="Tuned rules: overrides/, custom/ and codeql/ below it.")
    baseline_paths: list[str] = Field(default_factory=lambda: ["javascript"])
    codeql_language: Literal["javascript", "java", "python"] = "javascript"
    line_tolerance: int = 3
    snyk_permission: str = Field(
        "",
        description="Who at Snyk allowed this benchmark, and when. Snyk's terms forbid benchmarking with the "
        "service and make performance-test results its confidential information.",
    )
    targets: list[Target] = Field(alias="target")

    @classmethod
    def load(cls, path: Path) -> Suite:
        suite = cls.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
        root = path.resolve().parent
        suite.rules_dir = (root / suite.rules_dir).resolve()
        for t in suite.targets:
            t.truth = (root / t.truth).resolve()
            t.path = (root / t.path).resolve() if t.path else None
        if "snyk-code" in suite.engines and not suite.snyk_permission.strip():
            raise BenchmarkError(
                "snyk-code is in this suite but `snyk_permission` is empty. Snyk's terms forbid using the service "
                '"to perform any benchmarking activities" and count performance-test results as its confidential '
                f"information ({SNYK_TERMS}). Record who at Snyk approved it and when, or drop the engine."
            )
        return suite


class Issue(BaseModel):
    """One labelled place in the code.

    ``vulnerable`` is exploitable as written. ``safe`` only looks like a weakness. ``hardening`` is true
    but depends on deployment or adds defence in depth (cookie flags, rate limits on ordinary pages):
    reports of it count neither for nor against an engine.
    """

    id: str
    label: Literal["vulnerable", "safe", "hardening"]
    cwes: list[str] = Field(min_length=1, description="Main CWE first, then others a correct report may carry.")
    path: str
    lines: tuple[int, int]
    also: list[tuple[str, int, int]] = Field(default_factory=list)  # other places a report of it may point at
    title: str = ""
    why: str = ""

    @property
    def vulnerable(self) -> bool:
        return self.label == "vulnerable"

    @property
    def spans(self) -> list[tuple[str, int, int]]:
        return [(self.path, *self.lines), *self.also]


class Truth(BaseModel):
    target: str
    commit: str
    reviewed_by: str = ""  # a person; empty = provisional
    labelled_by: str = ""
    issues: list[Issue] = Field(default_factory=list)

    @classmethod
    def load(cls, path: Path, target: Target) -> Truth:
        if not path.is_file():
            return cls(target=target.name, commit=target.commit)
        truth = cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        if truth.commit != target.commit:
            raise BenchmarkError(f"{path.name} labels commit {truth.commit[:12]}, the suite pins {target.commit[:12]}")
        dup = {i.id for i in truth.issues if sum(j.id == i.id for j in truth.issues) > 1}
        if dup:
            raise BenchmarkError(f"{path.name}: duplicate issue ids {sorted(dup)}")
        return truth


# ---- scoring -----------------------------------------------------------------------------


class Site(BaseModel):
    """What a developer would open: one place, one kind of weakness, however many rules hit it."""

    path: str
    line: int
    end_line: int
    family: str
    cwes: list[str]
    rules: list[str]
    message: str = ""

    @property
    def id(self) -> str:
        return hashlib.sha256(f"{self.path}|{self.line}|{self.family}".encode()).hexdigest()[:8]


def sites(findings: Iterable[Finding]) -> list[Site]:
    out: dict[tuple[str, int, str], Site] = {}
    for f in findings:
        fam = family(f.cwe[0]) if f.cwe else "unknown"
        s = out.setdefault(
            (f.path, f.start_line, fam),
            Site(
                path=f.path, line=f.start_line, end_line=f.end_line, family=fam, cwes=[], rules=[], message=f.message
            ),
        )  # fmt: skip
        s.cwes = sorted({*s.cwes, *f.cwe})
        s.rules = sorted({*s.rules, f.rule_id})
        s.end_line = max(s.end_line, f.end_line)
    return sorted(out.values(), key=lambda s: (s.path, s.line, s.family))


def _matches(site: Site, issue: Issue, tol: int) -> bool:
    if site.cwes and not {family(c) for c in issue.cwes} & {family(c) for c in site.cwes}:
        return False
    return any(p == site.path and site.line - tol <= hi and lo <= site.end_line + tol for p, lo, hi in issue.spans)


def _distance(site: Site, issue: Issue) -> int:
    gaps = [max(lo - site.end_line, site.line - hi, 0) for p, lo, hi in issue.spans if p == site.path]
    return min(gaps, default=10**9)


def wilson(k: int, n: int) -> tuple[float, float]:
    """95% interval for a proportion. The label sets are small, so the point value alone misleads."""
    if n == 0:
        return 0.0, 1.0
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    d = 1 + z * z / n
    return max(0.0, (mid - half) / d), min(1.0, (mid + half) / d)


class Score(BaseModel):
    target: str
    role: str
    engine: str
    variant: Variant
    findings: int
    true_sites: int
    false_sites: int
    hardening: int = 0
    unlabelled: list[Site] = Field(default_factory=list)
    found: list[str] = Field(default_factory=list)  # ids of vulnerable issues reported
    missed: list[str] = Field(default_factory=list)
    flagged_safe: list[str] = Field(default_factory=list)  # ids of safe issues reported anyway
    note: str = ""


def score(
    target: Target, truth: Truth, engine: str, variant: Variant, findings: Sequence[Finding], tol: int, note: str = ""
) -> Score:
    vulnerable = [i for i in truth.issues if i.vulnerable]
    found: set[str] = set()
    safe: set[str] = set()
    true_sites = false_sites = hardening = 0
    unlabelled = []
    for s in sites(findings):
        hits = [i for i in truth.issues if _matches(s, i, tol)]
        if not hits:
            unlabelled.append(s)
            continue
        # A safe and a vulnerable line can sit within the tolerance of each other; the nearer one is meant.
        near = min(_distance(s, i) for i in hits)
        hits = [i for i in hits if _distance(s, i) == near]
        real = {i.id for i in hits if i.vulnerable}
        if real:
            true_sites += 1
            found |= real
        elif any(i.label == "hardening" for i in hits):
            hardening += 1
        else:
            false_sites += 1
            safe |= {i.id for i in hits}
    return Score(
        target=target.name, role=target.role, engine=engine, variant=variant, findings=len(findings),
        true_sites=true_sites, false_sites=false_sites, hardening=hardening, unlabelled=unlabelled, found=sorted(found),
        missed=sorted(i.id for i in vulnerable if i.id not in found), flagged_safe=sorted(safe), note=note,
    )  # fmt: skip


class Total(BaseModel):
    """Scores of one engine and variant pooled over targets."""

    engine: str
    variant: Variant
    found: int
    vulnerable: int
    true_sites: int
    false_sites: int
    unlabelled: int
    hardening: int
    targets: int

    @property
    def recall(self) -> float:
        return self.found / self.vulnerable if self.vulnerable else 0.0

    @property
    def precision(self) -> tuple[float, float]:
        """(every unlabelled site is noise, every unlabelled site is real)."""
        n = self.true_sites + self.false_sites + self.unlabelled
        return (self.true_sites / n, (self.true_sites + self.unlabelled) / n) if n else (0.0, 0.0)

    @property
    def strict_precision(self) -> float:
        """Precision for a team that does not want hardening reports at all."""
        n = self.true_sites + self.false_sites + self.unlabelled + self.hardening
        return self.true_sites / n if n else 0.0

    @property
    def f1(self) -> float | None:
        if self.unlabelled:
            return None
        p = self.precision[0]
        return 2 * p * self.recall / (p + self.recall) if p + self.recall else 0.0


def totals(scores: Sequence[Score], role: str) -> list[Total]:
    out: dict[tuple[str, Variant], Total] = {}
    for s in scores:
        if s.role != role:
            continue
        t = out.setdefault(
            (s.engine, s.variant),
            Total(
                engine=s.engine, variant=s.variant, found=0, vulnerable=0, true_sites=0, false_sites=0, unlabelled=0,
                hardening=0, targets=0,
            ),
        )  # fmt: skip
        t.found += len(s.found)
        t.vulnerable += len(s.found) + len(s.missed)
        t.true_sites += s.true_sites
        t.false_sites += s.false_sites
        t.unlabelled += len(s.unlabelled)
        t.hardening += s.hardening
        t.targets += 1
    return list(out.values())


# ---- scanning ----------------------------------------------------------------------------


def _head(path: Path) -> str:
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(path), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    return proc.stdout.strip()


def checkout(t: Target, work: Path) -> None:
    """Clone a target that has no local path, at the pinned commit."""
    if t.path is None:
        t.path = work / "targets" / t.name
        if not t.path.is_dir():
            t.path.mkdir(parents=True)
            for args in (
                ["init", "-q"], ["remote", "add", "origin", t.repo],
                ["fetch", "-q", "--depth", "1", "origin", t.commit], ["checkout", "-q", "FETCH_HEAD"],
            ):  # fmt: skip
                cmd = ["git", "-C", str(t.path), *args]
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
                if proc.returncode:
                    raise BenchmarkError(f"{t.name}: git {args[0]} failed: {proc.stderr.strip()[-300:]}")
    if (head := _head(t.path)) != t.commit:
        raise BenchmarkError(f"{t.name}: {t.path} is at {head[:12] or 'no commit'}, the suite pins {t.commit[:12]}")


def _cfg(base: HarnessConfig, suite: Suite, t: Target, rules_dir: Path, work: Path) -> HarnessConfig:
    baseline = base.baseline.model_copy(update={"paths": suite.baseline_paths})
    return base.model_copy(
        update={
            "target": t.root, "rules_dir": rules_dir, "work_dir": work, "baseline": baseline,
            "codeql_language": suite.codeql_language, "exclude": [*base.exclude, *t.exclude], "rule_path_excludes": {},
        }
    )  # fmt: skip


def _untuned_rules(baseline: BaselineRules, work: Path) -> Path:
    """A rules folder holding only the fetched baseline, so nothing tuned can leak into the untuned scan."""
    stock = work / "stock-rules"
    stock.mkdir(parents=True, exist_ok=True)
    fetch_baseline(baseline, stock / "baseline")
    return stock


def _snyk_findings(cfg: HarnessConfig, out: Path) -> tuple[list[Finding], list[Finding]]:
    sarif = snyk_mod.SnykCode(cfg.snyk_bin, cfg.snyk_org).scan(cfg.target, out / "snyk.sarif")
    open_, _, _, _, ignored = snyk_mod.load(sarif, cfg.target, cfg.exclude)
    return [*open_, *(f for f, _ in ignored)], open_


def scan(suite: Suite, base: HarnessConfig, work: Path) -> list[Score]:
    """Scan every target with every engine, untuned and tuned, and score the results."""
    scores: list[Score] = []
    baseline = base.baseline.model_copy(update={"paths": suite.baseline_paths})
    stock = _untuned_rules(baseline, work)
    if "opengrep" in suite.engines:
        fetch_baseline(baseline, suite.rules_dir / "baseline")
    for t in suite.targets:
        checkout(t, work)
        truth = Truth.load(t.truth, t)
        for name in suite.engines:
            out = work / t.name / name
            out.mkdir(parents=True, exist_ok=True)
            results: list[tuple[Variant, list[Finding], str]]
            if name == "snyk-code":
                every, open_ = _snyk_findings(_cfg(base, suite, t, stock, work / t.name), out)
                note = "Snyk Code rules cannot be tuned; tuned = findings left after ignores recorded in Snyk"
                results = [("untuned", every, ""), ("tuned", open_, note)]
            else:
                results = []
                for variant, rules in (("untuned", stock), ("tuned", suite.rules_dir)):
                    cfg = _cfg(base, suite, t, rules, work / t.name)
                    findings, own = _engine_findings(name, cfg, out / variant)
                    note = "no tuned rules yet: same as untuned" if variant == "tuned" and not own else ""
                    results.append((variant, findings, note))  # type: ignore[arg-type]
            for variant, findings, note in results:
                kept = [f for f in findings if not is_excluded(Path(f.path), [*base.exclude, *t.exclude])]
                s = score(t, truth, name, variant, kept, suite.line_tolerance, note)
                log.info("%s %s %s: %d findings, %d unlabelled", t.name, name, variant, len(kept), len(s.unlabelled))
                scores.append(s)
    return scores


_CODEQL: dict[Path, CodeQLEngine] = {}


def _engine_findings(name: str, cfg: HarnessConfig, out: Path) -> tuple[list[Finding], int]:
    """(findings, how many tuned or custom rules took part)."""
    engine: Engine
    if name == "codeql":
        # One database and one baseline analysis per target; only the rules differ between variants.
        engine = _CODEQL.setdefault(cfg.target, CodeQLEngine(lambda: cfg))
        engine.cfg = lambda: cfg
    else:
        engine = OpenGrepEngine(lambda: cfg, OpenGrep(cfg.opengrep_bin, cfg.opengrep_timeout_s))
    rules = engine.load()
    _, findings = engine.scan(rules, out)
    return findings, sum(e.origin != "baseline" for e in rules.entries.values())


# ---- labelling ---------------------------------------------------------------------------


def write_pending(suite: Suite, scores: Sequence[Score]) -> list[Path]:
    """Unlabelled places per target, without saying which engine or rule reported them."""
    written = []
    for t in suite.targets:
        pending: dict[str, Site] = {}
        for s in scores:
            if s.target == t.name:
                pending.update({x.id: x for x in s.unlabelled})
        path = t.truth.with_name(f"{t.truth.stem}.pending.yaml")
        if not pending:
            path.unlink(missing_ok=True)
            continue
        rows = [
            {"id": x.id, "label": None, "cwes": x.cwes, "path": x.path,
             "lines": [x.line, x.end_line], "title": "", "why": ""}
            for x in sorted(pending.values(), key=lambda x: (x.path, x.line, x.family))
        ]  # fmt: skip
        head = (
            "# Places at least one engine reported that the truth file does not cover. Decide each from the code,\n"
            "# set `label` (vulnerable, safe or hardening), and move it to the truth file. Which engine reported it\n"
            "# is left out on purpose.\n"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        body = yaml.safe_dump({"issues": rows}, sort_keys=False, width=110)
        path.write_text(head + body, encoding="utf-8")
        written.append(path)
    return written


# ---- report ------------------------------------------------------------------------------


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _precision(t: Total) -> str:
    lo, hi = t.precision
    return _pct(lo) if not t.unlabelled else f"{_pct(lo)} to {_pct(hi)}"


def _table(rows: Sequence[Total]) -> list[str]:
    head = ["Engine", "Rules", "Vulns found", "Recall (95% CI)", "Real / false / unlabelled", "Precision", "F1"]
    head += ["Hardening", "Precision if hardening is noise"]
    lines = ["| " + " | ".join(head) + " |", "|---|---|" + "---:|" * 7]
    for t in rows:
        lo, hi = wilson(t.found, t.vulnerable)
        cells = [
            LABELS[t.engine],
            t.variant,
            f"{t.found} of {t.vulnerable}",
            f"{_pct(t.recall)} ({_pct(lo)} to {_pct(hi)})",
            f"{t.true_sites} / {t.false_sites} / {t.unlabelled}",
            _precision(t),
            f"{t.f1:.2f}" if t.f1 is not None else "n/a",
            str(t.hardening),
            _pct(t.strict_precision),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def _changes(scores: Sequence[Score]) -> list[str]:
    lines = []
    cells = {(s.target, s.engine, s.variant): s for s in scores}
    for (target, engine, variant), after in cells.items():
        before = cells.get((target, engine, "untuned"))
        if variant != "tuned" or before is None:
            continue
        gained, lost = set(after.found) - set(before.found), set(before.found) - set(after.found)
        text = (
            after.note
            or f"finds {len(gained)} more, loses {len(lost)}; false places {before.false_sites} → {after.false_sites}"
        )
        lines.append(
            f"- **{target}, {LABELS[engine]}:** {text}"
            + (f". Gained: {', '.join(sorted(gained))}" if gained else "")
            + (f". **Lost: {', '.join(sorted(lost))}**" if lost else "")
        )
    return lines


def _by_family(scores: Sequence[Score], truths: dict[str, Truth], engines: Sequence[str], role: str) -> list[str]:
    issues = {(n, i.id): i for n, t in truths.items() for i in t.issues if i.vulnerable}
    in_role = {s.target for s in scores if s.role == role}
    fams: dict[str, list[tuple[str, str]]] = {}
    for key, i in issues.items():
        if key[0] in in_role:
            fams.setdefault(family(i.cwes[0]), []).append(key)
    cols = [(e, v) for e in engines for v in ("untuned", "tuned")]
    found = {(s.engine, s.variant): set() for s in scores}  # type: dict[tuple[str, str], set[tuple[str, str]]]
    for s in scores:
        found[(s.engine, s.variant)] |= {(s.target, i) for i in s.found}
    lines = [
        "| Weakness | Labelled | " + " | ".join(f"{LABELS[e]} {v}" for e, v in cols) + " |",
        "|---|---:|" + "---:|" * len(cols),
    ]
    for _, keys in sorted(fams.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        cwes = sorted({issues[k].cwes[0] for k in keys}, key=lambda c: cwe_num(c) or 0)
        cells = " | ".join(str(len(found.get(c, set()) & set(keys))) for c in cols)
        lines.append(f"| {', '.join(cwes)} | {len(keys)} | {cells} |")
    return lines


def render(suite: Suite, scores: Sequence[Score], versions: dict[str, str]) -> str:
    truths = {t.name: Truth.load(t.truth, t) for t in suite.targets}
    unsigned = [n for n, t in truths.items() if not t.reviewed_by]
    lines = [f"# Benchmark: {suite.name}", "", f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC. No model calls.", ""]
    if unsigned:
        lines += [
            f"> **Provisional.** No person has reviewed the labels for {', '.join(unsigned)}. Treat every number "
            "below as a draft.",
            "",
        ]
    holdout, training = totals(scores, "holdout"), totals(scores, "tuned-on")
    lines += ["## Holdout targets", ""]
    if holdout:
        lines += ["The comparison to quote: no rule was written while looking at this code.", "", *_table(holdout), ""]
        lines += ["### By weakness", "", *_by_family(scores, truths, suite.engines, "holdout"), ""]
    else:
        lines += ["None in this suite, so it says nothing yet about how tuned rules do on new code.", ""]
    if training:
        lines += [
            "## Targets the rules were tuned on", "",
            "Untuned rows are a fair comparison. Tuned rows are not: the rules were written against this code.", "",
            *_table(training), "",
        ]  # fmt: skip
    lines += ["## What tuning changed", "", *_changes(scores), ""]
    lines += ["## Targets", "", "| Target | Role | Commit | Vulnerable | Safe | Hardening | Labels signed by |"]
    lines += ["|---|---|---|---:|---:|---:|---|"]
    for t in suite.targets:
        tr = truths[t.name]
        n, safe, hard = (sum(i.label == k for i in tr.issues) for k in ("vulnerable", "safe", "hardening"))
        signed = tr.reviewed_by or "nobody yet"
        lines.append(f"| {t.name} | {t.role} | `{t.commit[:12]}` | {n} | {safe} | {hard} | {signed} |")
    lines += [
        "",
        "## How to read this",
        "",
        "- A **place** is one line and one kind of weakness, however many rules hit it.",
        f"- A report counts when it is within {suite.line_tolerance} lines of a label and of the same CWE family.",
        "- Precision is a range while some places are unlabelled: low end if all of them are noise, high end if all "
        "are real.",
        "- **Hardening** counts true but deployment-dependent reports (cookie flags, rate limits on ordinary pages). "
        "They are left out of precision and recall; the last column shows precision if they count as noise.",
        "- Authorization and business-logic flaws are not labelled: no pattern or data-flow rule expresses them.",
        "- Recall is against the labelled issues only. Vulnerabilities nobody has labelled are invisible to it.",
        "",
        "Versions: " + ", ".join(f"{k} {v}" for k, v in versions.items()),
        "",
    ]
    return "\n".join(lines)


def versions(suite: Suite, base: HarnessConfig) -> dict[str, str]:
    out: dict[str, str] = {}
    if "opengrep" in suite.engines:
        out["OpenGrep"] = OpenGrep(base.opengrep_bin).version()
        out["opengrep-rules"] = base.baseline.ref[:12]
    if "codeql" in suite.engines:
        out["CodeQL"] = CodeQLEngine(lambda: base).cli.version()
        out["CodeQL suite"] = base.codeql_suite
    return out


def run(suite: Suite, base: HarnessConfig, work: Path) -> tuple[Path, dict[str, Any]]:
    """Scan, score and report. Results go to ``work``, which is git-ignored."""
    scores = scan(suite, base, work)
    pending = write_pending(suite, scores)
    report = work / "benchmark.md"
    report.write_text(render(suite, scores, versions(suite, base)), encoding="utf-8")
    doc = {"suite": suite.name, "scores": [s.model_dump() for s in scores]}
    (work / "benchmark.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, width=110), encoding="utf-8")
    return report, {"pending": pending, "scores": scores}
