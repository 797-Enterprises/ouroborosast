"""Ruleset management.

Layout under ``rules_dir``::

    baseline/   upstream OpenGrep rules, fetched at a pinned commit (git-ignored)
    overrides/  tuned replacements for baseline rules, keyed by the *same* rule id
    custom/     new rules authored by the harness (ids namespaced ``ouroborosast.``)

The effective ruleset is materialised into a scratch directory on every scan: baseline
rules with overrides substituted by id, plus custom rules. Baseline files are never
edited, so an upstream bump is a ref change and every tuned rule is reviewable as a
whole-rule diff against its origin.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import re
import shutil
import subprocess
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

import yaml

from .config import BaselineRules

log = logging.getLogger(__name__)

CUSTOM_PREFIX = "ouroborosast."
RULE_SUFFIXES = (".yaml", ".yml")
_SEVERITY_ORDER = {"INFO": 0, "LOW": 0, "WARNING": 1, "MEDIUM": 1, "ERROR": 2, "HIGH": 2, "CRITICAL": 3}

# Keys whose values *add* matches vs. keys that *remove* matches.
_POSITIVE_KEYS = {"pattern", "pattern-regex", "pattern-sources", "pattern-sinks", "pattern-either"}
_NEGATIVE_KEYS = {
    "pattern-not",
    "pattern-not-inside",
    "pattern-not-regex",
    "pattern-sanitizers",
    "metavariable-regex",
    "metavariable-pattern",
    "metavariable-comparison",
    "pattern-inside",
    "focus-metavariable",
}


def canonical(rule: dict[str, Any]) -> str:
    return json.dumps(rule, sort_keys=True, default=str)


def rule_hash(rule: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(rule).encode()).hexdigest()[:16]


def dump_rule(rule: dict[str, Any]) -> str:
    """Source text of a rule: YAML for OpenGrep, the query itself for CodeQL (see ``codeql``)."""
    if "ql" in rule:
        return str(rule["ql"])
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False, allow_unicode=True, width=100)


def parse_single_rule(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse LLM-produced YAML into exactly one rule, returning (rule, errors)."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return None, [f"YAML parse error: {e}"]
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return None, ["document must be a mapping with a `rules:` list"]
    if len(doc["rules"]) != 1 or not isinstance(doc["rules"][0], dict):
        return None, ["`rules:` must contain exactly one rule mapping"]
    rule = doc["rules"][0]
    errors = [f"missing required key `{k}`" for k in ("id", "message", "severity", "languages") if k not in rule]
    if not isinstance(rule.get("id", ""), str) or not re.fullmatch(r"[A-Za-z0-9_.\-]+", str(rule.get("id", ""))):
        errors.append("rule id must match [A-Za-z0-9_.-]+")
    return rule, errors


@dataclass
class RuleEntry:
    """One rule in the effective set.

    ``qid`` is the qualified id the harness keys on. Upstream reuses bare ids across
    files (``template-explicit-unescape`` exists for EJS, Pug and Mustache), so baseline
    rules are qualified by their directory, exactly as OpenGrep does in ``check_id``:
    ``javascript.express.security.audit.xss.ejs.template-explicit-unescape``. Custom
    rules are already namespaced (``ouroborosast.*``) and use their id as-is.
    """

    qid: str
    rule: dict[str, Any]
    origin: str  # "baseline" | "override" | "custom"
    file: Path  # file the rule was loaded from
    upstream_test: Path | None = None
    baseline_rule: dict[str, Any] | None = None  # original, for overrides

    @property
    def id(self) -> str:
        return str(self.rule["id"])


def qualify(rel_dir: Path, rule_id: str) -> str:
    return ".".join([*rel_dir.parts, rule_id]) if rel_dir.parts else rule_id


@dataclass
class Ruleset:
    rules_dir: Path
    entries: dict[str, RuleEntry] = field(default_factory=dict)
    rule_suffix: ClassVar[str] = ".yaml"

    # ---- loading -----------------------------------------------------------------
    @classmethod
    def load(cls, rules_dir: Path, categories: Sequence[str] | None = None) -> Ruleset:
        """Load baseline + overrides + custom. ``categories`` filters *baseline* rules by
        ``metadata.category`` (upstream mixes security with correctness, best-practice and
        portability rules); harness-authored custom rules are always security rules."""
        rs = cls(rules_dir=rules_dir)
        base_dir = rules_dir / "baseline"
        wanted = set(categories) if categories else None
        for f, rule in _iter_rules(base_dir):
            if wanted is not None and (rule.get("metadata") or {}).get("category") not in wanted:
                continue
            qid = qualify(f.parent.relative_to(base_dir), str(rule["id"]))
            if qid in rs.entries:
                log.warning("duplicate baseline rule %s in %s; keeping first", qid, f)
                continue
            rs.entries[qid] = RuleEntry(qid, rule, "baseline", f, upstream_test=_find_test(f, rule))
        for f, rule in _iter_rules(rules_dir / "overrides"):
            qid = f.stem  # override files are named by the qid they replace
            base = rs.entries.get(qid)
            if base is None or base.id != str(rule["id"]):
                log.warning("override %s does not match a baseline rule; ignoring", f)
                continue
            rs.entries[qid] = RuleEntry(
                qid, rule, "override", f, upstream_test=base.upstream_test, baseline_rule=base.rule
            )
        for f, rule in _iter_rules(rules_dir / "custom"):
            qid = str(rule["id"])
            rs.entries[qid] = RuleEntry(qid, rule, "custom", f)
        return rs

    @property
    def ids(self) -> list[str]:
        return list(self.entries)

    def get(self, qid: str) -> RuleEntry | None:
        return self.entries.get(qid)

    # ---- materialise -------------------------------------------------------------
    def materialise(self, dest: Path, path_excludes: Mapping[str, Sequence[str]] | None = None) -> Path:
        """Write the effective ruleset to ``dest``, one rule per file.

        Baseline/override rules go into ``<dest>/<qid dirs>/`` so OpenGrep's path-derived
        ``check_id`` ends with the qid and maps back unambiguously. ``path_excludes`` (qid or
        bare rule id -> OpenGrep path patterns) adds human-configured ``paths.exclude`` to the
        written copy only: the rule the tuner sees and edits stays as it was.
        """
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        for qid, e in sorted(self.entries.items()):
            parents = ["custom"] if e.origin == "custom" else qid.split(".")[: -len(e.id.split("."))]
            d = dest.joinpath(*parents)
            d.mkdir(parents=True, exist_ok=True)
            rule = e.rule
            extra = list((path_excludes or {}).get(qid) or (path_excludes or {}).get(e.id) or [])
            if extra:
                rule = copy.deepcopy(e.rule)
                paths = rule.setdefault("paths", {})
                paths["exclude"] = [*(paths.get("exclude") or []), *extra]
            (d / f"{_safe(e.id)}.yaml").write_text(dump_rule(rule))
        return dest

    # ---- persistence -------------------------------------------------------------
    def write_override(self, qid: str, rule: dict[str, Any], test_code: str, test_ext: str) -> Path:
        base = self.entries[qid]
        if str(rule["id"]) != base.id:
            raise ValueError("an override must keep the rule id")
        path = self._write(self.rules_dir / "overrides", qid, rule, test_code, test_ext)
        self.entries[qid] = RuleEntry(
            qid, rule, "override", path, upstream_test=base.upstream_test, baseline_rule=base.baseline_rule or base.rule
        )
        return path

    def write_custom(self, rule: dict[str, Any], test_code: str, test_ext: str) -> Path:
        qid = str(rule["id"])
        path = self._write(self.rules_dir / "custom", qid, rule, test_code, test_ext)
        self.entries[qid] = RuleEntry(qid, rule, "custom", path)
        return path

    @classmethod
    def _write(cls, d: Path, stem: str, rule: dict[str, Any], test_code: str, test_ext: str) -> Path:
        d.mkdir(parents=True, exist_ok=True)
        stem = _safe(stem)
        ext = normalise_ext(test_ext)
        path = d / f"{stem}{cls.rule_suffix}"
        path.write_text(dump_rule(rule))
        for old in d.glob(f"{stem}.*"):
            if old.suffix not in (*RULE_SUFFIXES, cls.rule_suffix, ext) and old.name[len(stem) :].count(".") == 1:
                old.unlink()
        (d / f"{stem}{ext}").write_text(test_code)
        return path


def normalise_ext(ext: str) -> str:
    ext = ext.strip() or ".js"
    ext = ext if ext.startswith(".") else "." + ext
    if not re.fullmatch(r"\.[A-Za-z0-9]{1,8}", ext) or ext in RULE_SUFFIXES:
        return ".js"
    return ext


def _safe(rule_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", rule_id)


def _iter_rules(d: Path) -> Iterator[tuple[Path, dict[str, Any]]]:
    if not d.is_dir():
        return
    for f in sorted(p for p in d.rglob("*") if p.suffix in RULE_SUFFIXES and p.is_file()):
        try:
            doc = yaml.safe_load(f.read_text())
        except yaml.YAMLError as e:
            log.warning("skipping unparseable rule file %s: %s", f, e)
            continue
        if not isinstance(doc, dict):
            continue
        for rule in doc.get("rules", []) or []:
            if isinstance(rule, dict) and "id" in rule:
                yield f, rule


def _find_test(rule_file: Path, rule: dict[str, Any]) -> Path | None:
    """Baseline rules ship with ``<stem>.<ext>`` test files next to the YAML."""
    for cand in sorted(rule_file.parent.glob(rule_file.stem + ".*")):
        if cand.suffix in RULE_SUFFIXES or cand.suffix == ".fixed" or ".fixed." in cand.name:
            continue
        try:
            text = cand.read_text(errors="ignore")
        except OSError:
            continue
        if f"ruleid: {rule['id']}" in text or f"ruleid:{rule['id']}" in text:
            return cand
    return None


# ---- mutation analysis (facts for OPA) ---------------------------------------------


def _walk(node: Any, key: str | None = None) -> Iterator[tuple[str | None, Any]]:
    yield key, node
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v, key)


def _strings_under(rule: dict[str, Any], keys: set[str]) -> set[str]:
    out: set[str] = set()
    for k, v in _walk(rule):
        if k in keys and isinstance(v, str):
            out.add(" ".join(v.split()))
    return out


def _severity_rank(rule: dict[str, Any]) -> int:
    return _SEVERITY_ORDER.get(str(rule.get("severity", "WARNING")).upper(), 1)


def _cwes(rule: dict[str, Any]) -> set[str]:
    cwe = (rule.get("metadata") or {}).get("cwe", [])
    items = cwe if isinstance(cwe, list) else [cwe]
    return {m.group(0).upper() for c in items for m in re.finditer(r"CWE-\d+", str(c), re.I)}


def mutation_facts(before: dict[str, Any], after: dict[str, Any]) -> dict[str, object]:
    """Structural diff between two versions of a rule, expressed as policy facts."""
    pos_before = _strings_under(before, _POSITIVE_KEYS)
    pos_after = _strings_under(after, _POSITIVE_KEYS)
    neg_before = _strings_under(before, _NEGATIVE_KEYS)
    neg_after = _strings_under(after, _NEGATIVE_KEYS)
    langs_before = set(map(str, before.get("languages", [])))
    langs_after = set(map(str, after.get("languages", [])))
    return {
        "id_changed": before.get("id") != after.get("id"),
        "mode_changed": before.get("mode", "search") != after.get("mode", "search"),
        "severity_downgraded": _severity_rank(after) < _severity_rank(before),
        "languages_removed": sorted(langs_before - langs_after),
        "paths_changed": before.get("paths") != after.get("paths"),
        "paths_exclude_added": bool((after.get("paths") or {}).get("exclude"))
        and (after.get("paths") or {}).get("exclude") != (before.get("paths") or {}).get("exclude"),
        "cwe_removed": sorted(_cwes(before) - _cwes(after)),
        "positive_patterns_removed": sorted(pos_before - pos_after),
        "positive_patterns_added": sorted(pos_after - pos_before),
        "negative_constraints_added": sorted(neg_after - neg_before),
        "has_autofix": "fix" in after or "fix-regex" in after,
        "unchanged": canonical(before) == canonical(after),
    }


def new_rule_facts(rule: dict[str, Any]) -> dict[str, object]:
    meta = rule.get("metadata") or {}
    return {
        "id": rule.get("id"),
        "namespaced": str(rule.get("id", "")).startswith(CUSTOM_PREFIX),
        "has_cwe": bool(_cwes(rule)),
        "has_message": bool(str(rule.get("message", "")).strip()),
        "severity": str(rule.get("severity", "")).upper(),
        "languages": list(map(str, rule.get("languages", []))),
        "category": meta.get("category"),
        "has_autofix": "fix" in rule or "fix-regex" in rule,
        "has_paths": "paths" in rule,
        "mode": rule.get("mode", "search"),
    }


# ---- baseline fetch ---------------------------------------------------------------


def fetch_baseline(spec: BaselineRules, dest: Path) -> str:
    """Sparse, shallow fetch of the pinned upstream ruleset into ``dest``."""
    marker = dest / ".ouroborosast-ref"
    stamp = f"{spec.repo} {spec.ref} {','.join(sorted(spec.paths))}"
    if marker.exists() and marker.read_text().strip() == stamp:
        return spec.ref
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=dest, check=True, capture_output=True, text=True)  # noqa: S603,S607

    git("init", "-q")
    git("remote", "add", "origin", spec.repo)
    git("sparse-checkout", "set", "--no-cone", *[f"/{p.strip('/')}/" for p in spec.paths], "/LICENSE")
    git("fetch", "-q", "--depth", "1", "origin", spec.ref)
    git("checkout", "-q", "FETCH_HEAD")
    shutil.rmtree(dest / ".git")
    marker.write_text(stamp + "\n")
    return spec.ref
