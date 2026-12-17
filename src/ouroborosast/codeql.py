"""CodeQL as a tuned engine: scan, query overrides, new queries, and their validation.

The mapping from the OpenGrep workflow:

=====================  ==========================================================
OpenGrep               CodeQL
=====================  ==========================================================
rule YAML              one ``.ql`` file; its QLDoc metadata carries id/severity/CWE
pinned rules repo      the query pack inside the pinned CodeQL bundle
override by rule id    replacement query with the same ``@id``; the baseline
                       query's results are dropped
``opengrep validate``  ``codeql query compile``
upstream test file     the query's test folder in github/codeql, run differentially:
                       the proposal must raise exactly the alerts the original does
``opengrep test``      a database built from the proposed test file, checked against
                       the same ``ruleid:`` / ``ok:`` comments
=====================  ==========================================================

A database is built once per run and the unmodified baseline suite is analysed once, since
neither changes while rules are tuned. Each iteration then runs only the harness's own
queries and merges the two results. In GitHub Actions, github/codeql-action installs CodeQL and
does both of those (``codeql_db``, ``codeql_sarif``); for the gate it runs the tuned queries too.

Licence: the queries are MIT, but GitHub's terms for the CodeQL CLI allow free use only on
open-source code (and in CI only when that code is hosted on GitHub.com). Everything else
needs GitHub Advanced Security. ``codeql_license`` must say which applies before it runs.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import unquote

from .models import Candidate, Finding, Span, TestOutcome, ValidationReport
from .rules import RuleEntry, Ruleset, canonical, new_rule_facts, normalise_ext
from .sarif import load_findings
from .source import is_excluded, read_lines

log = logging.getLogger(__name__)

CUSTOM_PREFIX = "ouroborosast/"
QUERY_SUFFIX = ".ql"
ACTION_DIR = ".ouroborosast-codeql"  # where the configuration for github/codeql-action is written
TERMS_URL = "https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md"

TESTS_REPO = "https://github.com/github/codeql.git"

_SEVERITY = {"error": "ERROR", "warning": "WARNING", "recommendation": "INFO"}
_RANK = {"INFO": 0, "WARNING": 1, "ERROR": 2}
_LEVELS = {"error", "warning", "note"}
_META_RE = re.compile(r"^@([\w.\-]+)\s*(.*)$")
_CWE_TAG_RE = re.compile(r"external/cwe/cwe-0*(\d+)", re.I)
_ANNOTATION_RE = re.compile(r"\b(ruleid|ok):\s*([\w./\-]+)")
# Predicates that tie a query to where code lives rather than to what it does.
_LOCATION_RE = re.compile(
    r"\b(getRelativePath|getAbsolutePath|getBaseName|getStem|getExtension|getFile|getFolder|getParentContainer|"
    r"getStartLine|getEndLine|getStartColumn|getEndColumn|hasLocationInfo|getLocation|getURL)\s*\("
)
# Secrets the extractor and evaluator have no use for. The target is untrusted code.
_SECRET_ENV_RE = re.compile(r"(_TOKEN|_API_KEY|_SECRET|_PASSWORD)$|^ANTHROPIC_")


class CodeQLError(RuntimeError):
    pass


# ---- queries as rules -------------------------------------------------------------------


def _split_doc(text: str) -> tuple[str, str]:
    """(metadata QLDoc, rest). The metadata comment is the first QLDoc, before any code."""
    m = re.match(r"\s*/\*\*(.*?)\*/", text, re.S)
    return (m.group(1), text[m.end() :]) if m else ("", text)


def metadata(text: str) -> dict[str, str]:
    doc, _ = _split_doc(text)
    meta: dict[str, str] = {}
    key = ""
    for raw in doc.splitlines():
        line = raw.strip().lstrip("*").strip()
        if m := _META_RE.match(line):
            key = m.group(1)
            meta[key] = m.group(2).strip()
        elif key and line:
            meta[key] = f"{meta[key]} {line}".strip()
    return meta


def parse_query(text: str, language: str) -> tuple[dict[str, Any] | None, list[str]]:
    """Read a ``.ql`` file into the rule mapping the rest of the harness uses.

    The query text itself is kept under ``ql`` and is what ``dump_rule`` prints.
    """
    meta = metadata(text)
    errors = [
        f"missing query metadata `@{k}`"
        for k in ("name", "description", "kind", "problem.severity", "id")
        if not meta.get(k)
    ]
    if errors:
        return None, errors
    if not re.fullmatch(r"[a-z0-9\-]+(/[a-z0-9\-]+)+", meta["id"]):
        errors.append("`@id` must be lowercase words separated by `/` and `-`, e.g. js/reflected-xss")
    if meta["kind"] not in ("problem", "path-problem"):
        errors.append("`@kind` must be problem or path-problem")
    if meta["problem.severity"] not in _SEVERITY:
        errors.append("`@problem.severity` must be error, warning or recommendation")
    tags = meta.get("tags", "").split()
    rule: dict[str, Any] = {
        "id": meta["id"],
        "message": f"{meta['name']}: {meta['description']}",
        "severity": _SEVERITY.get(meta["problem.severity"], ""),
        "languages": [language],
        "mode": meta["kind"],
        "metadata": {
            "cwe": [f"CWE-{int(m.group(1))}" for t in tags if (m := _CWE_TAG_RE.fullmatch(t))],
            "category": "security" if "security" in tags else "other",
            "security-severity": meta.get("security-severity", ""),
            "precision": meta.get("precision", ""),
        },
        "ql": text if text.endswith("\n") else text + "\n",
    }
    return rule, errors


def query_stem(text: str) -> str:
    """File name for a query, the same wherever it is written: CodeQL's compilation cache depends on it, and
    a query compiled under one name is compiled again, for a minute or more, under another."""
    return re.sub(r"[^\w\-]", "_", metadata(text).get("id", "")) or "query"


def _code(text: str) -> str:
    _, body = _split_doc(text)
    body = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
    return re.sub(r"//[^\n]*", "", body)


def _code_lines(text: str) -> set[str]:
    return {" ".join(ln.split()) for ln in _code(text).splitlines() if ln.strip(" \t{}()")}


def _location_uses(text: str) -> list[str]:
    return sorted(m.group(1) for m in _LOCATION_RE.finditer(_code(text)))


def _score(rule: dict[str, Any]) -> float:
    try:
        return float((rule.get("metadata") or {}).get("security-severity") or 0)
    except ValueError:
        return 0.0


def mutation_facts(before: dict[str, Any], after: dict[str, Any]) -> dict[str, object]:
    """The same policy facts ``rules.mutation_facts`` gives for YAML, read from query text."""
    old, new = _code_lines(before["ql"]), _code_lines(after["ql"])
    mb, ma = before.get("metadata") or {}, after.get("metadata") or {}
    return {
        "id_changed": before["id"] != after["id"],
        "mode_changed": before["mode"] != after["mode"],
        # Code scanning takes an alert's severity from @security-severity and only treats a query
        # as a security query when it has the security tag, so losing either is a downgrade.
        "severity_downgraded": _RANK.get(after["severity"], 0) < _RANK.get(before["severity"], 0)
        or _score(after) < _score(before)
        or (mb.get("category") == "security" and ma.get("category") != "security"),
        "languages_removed": [],
        "paths_changed": _location_uses(before["ql"]) != _location_uses(after["ql"]),
        "paths_exclude_added": len(_location_uses(after["ql"])) > len(_location_uses(before["ql"])),
        "cwe_removed": sorted(set(mb.get("cwe", [])) - set(ma.get("cwe", []))),
        "positive_patterns_removed": sorted(old - new),
        "positive_patterns_added": sorted(new - old),
        "negative_constraints_added": [],
        "has_autofix": False,
        "unchanged": canonical(before) == canonical(after) or (old == new and before["id"] == after["id"]),
    }


def new_query_facts(rule: dict[str, Any]) -> dict[str, object]:
    facts = new_rule_facts(rule)
    facts["namespaced"] = str(rule.get("id", "")).startswith(CUSTOM_PREFIX)
    facts["has_paths"] = bool(_location_uses(str(rule.get("ql", ""))))
    facts["mode"] = rule.get("mode", "problem")
    return facts


@dataclass
class QuerySet(Ruleset):
    """The effective CodeQL queries: baseline suite, overrides by ``@id``, and custom queries.

    ``rules_dir`` is ``<rules_dir>/codeql`` with ``overrides/`` and ``custom/`` below it.
    """

    rule_suffix: ClassVar[str] = QUERY_SUFFIX

    @classmethod
    def load_queries(
        cls,
        rules_dir: Path,
        language: str,
        baseline: Iterable[Path],
        tests: Mapping[str, Path] | None = None,
        keep_orphans: bool = False,
    ) -> QuerySet:
        """``keep_orphans`` lists overrides whose baseline query is not installed (reports only)."""
        qs = cls(rules_dir=rules_dir)
        for f in baseline:
            rule, _ = parse_query(f.read_text(encoding="utf-8"), language)
            if rule is not None and rule["id"] not in qs.entries:
                test = (tests or {}).get(query_path(f))
                qs.entries[rule["id"]] = RuleEntry(rule["id"], rule, "baseline", f, upstream_test=test)
        for origin in ("override", "custom"):
            d = rules_dir / ("overrides" if origin == "override" else "custom")
            for f in sorted(d.glob(f"*{QUERY_SUFFIX}")) if d.is_dir() else []:
                rule, errors = parse_query(f.read_text(encoding="utf-8"), language)
                if rule is None or errors:
                    log.warning("skipping unusable query %s: %s", f, "; ".join(errors))
                    continue
                base = qs.entries.get(rule["id"])
                if origin == "override" and base is None and not keep_orphans:
                    log.warning("override %s does not match a baseline query; ignoring", f)
                    continue
                qs.entries[rule["id"]] = RuleEntry(
                    rule["id"],
                    rule,
                    origin,
                    f,
                    upstream_test=base.upstream_test if base and origin == "override" else None,
                    baseline_rule=base.rule if base and origin == "override" else None,
                )
        return qs

    @property
    def own(self) -> list[RuleEntry]:
        """Queries the harness maintains, which are the only ones re-run each iteration."""
        return [e for e in self.entries.values() if e.origin != "baseline"]


def query_path(f: Path) -> str:
    """``Security/CWE-079/ReflectedXss.ql``: how upstream tests name the query they cover."""
    parts = f.parts
    return "/".join(parts[parts.index("Security") :]) if "Security" in parts else f.name


# ---- SARIF ------------------------------------------------------------------------------


def _artifacts(node: Any) -> Iterable[dict[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "artifactLocation" and isinstance(v, dict):
                yield v
            else:
                yield from _artifacts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _artifacts(v)


def read_sarif(path: Path | None) -> dict[str, Any]:
    """Results another tool wrote; a missing or unreadable file means CodeQL did not finish."""
    if path is None:
        raise CodeQLError("codeql_db is set but codeql_sarif is not")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CodeQLError(f"no usable CodeQL results at {path}: {e}") from e
    if not isinstance(doc, dict) or not doc.get("runs"):
        raise CodeQLError(f"no CodeQL run in {path}")
    return doc


def merge_sarif(
    docs: Sequence[dict[str, Any]],
    root: Path,
    drop: set[str],
    exclude: Sequence[str] = (),
    path_excludes: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """One SARIF document in the shape the shared ingestion expects.

    ``drop`` holds ids whose results in the first (baseline) document are replaced by the
    second's. CodeQL leaves out the matched code and percent-encodes paths; both are filled in
    from the source here, so fingerprints and ledger entries mean the same as for OpenGrep.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    driver: dict[str, Any] = {"name": "CodeQL"}
    seen: set[tuple[str, str, int, str]] = set()
    for n, doc in enumerate(docs):
        for run in doc.get("runs", []):
            tool = run.get("tool", {})
            driver = {k: v for k, v in tool.get("driver", {}).items() if k not in ("rules", "notifications")} or driver
            for comp in (tool.get("driver", {}), *(tool.get("extensions") or [])):
                for r in comp.get("rules") or []:
                    if not (n == 0 and r.get("id") in drop):
                        rules[r["id"]] = r
            for res in run.get("results", []):
                rid = str(res.get("ruleId", ""))
                if n == 0 and rid in drop:
                    continue
                for art in _artifacts(res):
                    art["uri"] = unquote(str(art.get("uri", "")))
                    art.pop("index", None)
                phys = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                path = phys.get("artifactLocation", {}).get("uri", "")
                if not path or ":" in path.split("/")[0] or is_excluded(Path(path), exclude):
                    continue
                if path_excludes and is_excluded(Path(path), path_excludes.get(rid, ())):
                    continue
                region = phys.setdefault("region", {})
                start = int(region.get("startLine", 1))
                end = int(region.setdefault("endLine", start))
                snippet = "\n".join(read_lines(root, path)[start - 1 : end])
                key = (rid, path, start, snippet)
                if key in seen:  # several sources reaching one sink
                    continue
                seen.add(key)
                region["snippet"] = {"text": snippet}
                # Indexes point into the documents being merged; the ids are enough.
                res.pop("ruleIndex", None)
                res.pop("rule", None)
                if res.get("level") not in _LEVELS:
                    level = (rules.get(rid, {}).get("defaultConfiguration") or {}).get("level")
                    res["level"] = level if level in _LEVELS else "warning"
                results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {**driver, "rules": list(rules.values())}}, "results": results}],
    }


# ---- CLI --------------------------------------------------------------------------------


def check_annotations(test_code: str, rule_id: str, reported: Iterable[int]) -> TestOutcome:
    """Compare alert lines with ``ruleid:`` / ``ok:`` comments, as ``opengrep test`` does.

    Stricter in one way: an alert on a line with no annotation fails the test.
    """
    lines = test_code.splitlines()
    expected: set[int] = set()
    errors: list[str] = []
    for i, text in enumerate(lines):
        for kind, rid in _ANNOTATION_RE.findall(text):
            if rid != rule_id:
                errors.append(f"line {i + 1}: annotation names `{rid}`, expected `{rule_id}`")
                continue
            # The annotated line is the next one that is not itself an annotation.
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or _ANNOTATION_RE.search(lines[j])):
                j += 1
            if kind == "ruleid" and j < len(lines):
                expected.add(j + 1)
    got = set(reported)
    if not expected:
        errors.append("test file has no `ruleid:` annotations")
    errors += [f"line {n}: expected an alert, got none" for n in sorted(expected - got)]
    errors += [f"line {n}: unexpected alert" for n in sorted(got - expected)]
    return TestOutcome(
        passed=not errors, expected_lines=sorted(expected), reported_lines=sorted(got), errors=errors[:20]
    )


def _ignore_globs(exclude: Sequence[str]) -> list[str]:
    return sorted({g for e in exclude for g in (e.strip("/"), f"**/{e.strip('/')}")})


def _memory_share(parts: int) -> int | None:
    """This machine's memory divided by ``parts``, in MB; None where the OS does not say."""
    try:
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / parts / 2**20)
    except (AttributeError, OSError, ValueError):  # Windows has no sysconf
        return None


class Batcher[V]:
    """Answers each key from one shared call for everything waiting at that moment, and remembers the answer.

    Compiling or scanning with several queries costs little more than with one, because most of the work is
    in the CodeQL libraries they share. One call runs at a time; keys that arrive meanwhile form the next.
    """

    def __init__(self, work: Callable[[list[str]], Mapping[str, V]], gather_s: float = 2.0) -> None:
        self.work, self.gather_s = work, gather_s
        self._cv = threading.Condition()
        self._busy = False
        self._waiting: list[str] = []
        self._done: dict[str, V | CodeQLError] = {}

    def get(self, key: str) -> V:
        with self._cv:
            if key not in self._done and key not in self._waiting:
                self._waiting.append(key)
            while key not in self._done:
                if self._busy:
                    self._cv.wait()
                else:
                    self._lead()
            value = self._done[key]
        if isinstance(value, CodeQLError):
            raise value
        return value

    def _lead(self) -> None:
        self._busy = True
        done: dict[str, V | CodeQLError] = {}
        batch: list[str] = []
        try:
            self._cv.wait(self.gather_s)  # proposals tend to arrive together
            batch, self._waiting = self._waiting, []
            self._cv.release()
            try:
                done = self._call(batch)
            finally:
                self._cv.acquire()
        finally:
            self._busy = False
            self._done.update(done)
            self._waiting = [k for k in batch if k not in done] + self._waiting
            self._cv.notify_all()

    def _call(self, batch: list[str]) -> dict[str, V | CodeQLError]:
        try:
            return dict(self.work(batch))
        except CodeQLError as e:
            if len(batch) == 1:
                return {batch[0]: e}
        # One bad query must not fail the others.
        return {k: v for key in batch for k, v in self._call([key]).items()}

    def put(self, keys: Sequence[str]) -> None:
        """Answer these now, in one call."""
        done = self._call(list(dict.fromkeys(keys)))
        with self._cv:
            self._done.update(done)


@dataclass
class CodeQL:
    """Thin wrapper around the CodeQL CLI.

    Compiling is most of the time a tuning run takes, so queries waiting to be compiled go into one call,
    which shares the work on the CodeQL libraries. At most one compile and two database commands run at
    once: a compile alone can take 6 GB. A database takes one command at a time.
    """

    binary: str = "codeql"
    language: str = "javascript"
    suite: str = "security-extended"
    license: str = ""
    timeout_s: int = 3600
    threads: int = 0
    ram_mb: int | None = None
    _db_slots: threading.Semaphore = field(default_factory=lambda: threading.Semaphore(2), repr=False)
    _db_locks: dict[Path, threading.Lock] = field(default_factory=dict, repr=False)
    _guard: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _compiled: Batcher[list[str]] = field(init=False, repr=False)
    _baseline: list[Path] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self._compiled = Batcher(self._compile)

    @property
    def exe(self) -> str | None:
        return shutil.which(self.binary)

    def check_license(self) -> None:
        if self.license not in ("open-source", "ghas"):
            raise CodeQLError(
                "CodeQL needs `codeql_license` set. GitHub's terms allow free use only on open-source code, and in "
                'CI only when it is hosted on GitHub.com: set "open-source" if that is true of this target, or '
                f'"ghas" if you hold a GitHub Advanced Security licence. Terms: {TERMS_URL}'
            )

    def _run(self, *args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
        exe = self.exe
        if exe is None:
            raise CodeQLError(f"codeql CLI not found: {self.binary}")
        cmd = [exe, *args]
        log.debug("exec %s", " ".join(cmd))
        env = {k: v for k, v in os.environ.items() if not _SECRET_ENV_RE.search(k)}
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary, argv list, no shell
                cmd, capture_output=True, text=True, timeout=self.timeout_s, check=False, env=env
            )
        except subprocess.TimeoutExpired as e:
            raise CodeQLError(f"codeql {' '.join(args[:2])} timed out after {self.timeout_s}s") from e
        if proc.returncode not in ok:
            detail = f"{proc.stdout}\n{proc.stderr}".strip()  # extractor errors arrive on either stream
            hint = ""
            if "Could not start Node.js" in detail:
                hint = "Node.js must be on PATH to extract TypeScript. "
            raise CodeQLError(f"codeql {' '.join(args[:2])} failed (rc={proc.returncode}): {hint}{detail[-1500:]}")
        return proc

    def _run_db(self, db: Path, *args: str) -> None:
        with self._guard:
            lock = self._db_locks.setdefault(db.resolve(), threading.Lock())
        with lock, self._db_slots:
            self._run(*args)

    def _eval_args(self) -> list[str]:
        # Two database commands can run beside a compile, so each gets a fifth of memory and it gets half.
        ram = self.ram_mb or _memory_share(5)
        return [f"--threads={self.threads}", *([f"--ram={ram}"] if ram else [])]

    def version(self) -> str:
        return self._run("version", "--format=terse").stdout.strip()

    @property
    def suite_spec(self) -> str:
        return f"codeql/{self.language}-queries:codeql-suites/{self.language}-{self.suite}.qls"

    def baseline_queries(self) -> list[Path]:
        if self._baseline is None:
            out = self._run("resolve", "queries", "--format=json", self.suite_spec).stdout
            self._baseline = sorted(Path(p) for p in json.loads(out))
        return self._baseline

    def library_root(self) -> Path | None:
        """Source of ``codeql/<language>-all`` in the installed bundle, to show a query's library code."""
        for q in self.baseline_queries()[:1]:
            for parent in q.parents:
                if parent.name == f"{self.language}-queries":
                    return next(iter(sorted((parent.parent / f"{self.language}-all").glob("*"))), None)
        return None

    def create_db(self, source: Path, db: Path, exclude: Sequence[str] = ()) -> Path:
        self.check_license()
        db.parent.mkdir(parents=True, exist_ok=True)
        args = [
            "database", "create", str(db.resolve()), f"--language={self.language}", "--build-mode=none",
            f"--source-root={source.resolve()}", "--overwrite", f"--threads={self.threads}",
        ]  # fmt: skip
        if exclude:
            cfg = db.parent / f"{db.name}-config.yml"
            cfg.write_text(json.dumps({"paths-ignore": _ignore_globs(exclude)}))  # JSON is valid YAML
            args.append(f"--codescanning-config={cfg.resolve()}")
        self._run_db(db, *args)
        return db

    def analyze(self, db: Path, queries: Sequence[str | Path], sarif_out: Path) -> dict[str, Any]:
        self.check_license()
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        specs = [str(q.resolve()) if isinstance(q, Path) else q for q in queries]
        self._run_db(
            db, "database", "analyze", str(db.resolve()), *specs, "--format=sarifv2.1.0", "--rerun",
            f"--output={sarif_out.resolve()}", *self._eval_args(),
        )  # fmt: skip
        doc: dict[str, Any] = json.loads(sarif_out.read_text(encoding="utf-8"))
        return doc

    def write_pack(self, dest: Path, queries: Iterable[str]) -> list[Path]:
        """A query pack that resolves against the bundle alone (no registry, no lock file)."""
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        deps = "".join(f'  codeql/{self.language}-{kind}: "*"\n' for kind in ("all", "queries"))
        (dest / "qlpack.yml").write_text(f"name: ouroborosast/effective\nversion: 0.0.0\ndependencies:\n{deps}")
        out = []
        for text in queries:
            out.append(dest / f"{query_stem(text)}{QUERY_SUFFIX}")
            out[-1].write_text(text, encoding="utf-8")
        return out

    def write_action_config(
        self, target: Path, queries: Sequence[str], exclude: Sequence[str] = (), workspace: Path | None = None
    ) -> Path:
        """Configuration that makes github/codeql-action run the baseline suite, with ``queries`` in place of
        the baseline queries that share their ids. CodeQL finds the suite from ``workspace``, the folder the
        action runs in, which is not the target when that is a subfolder."""
        root = target / ACTION_DIR
        self.write_pack(root, queries)
        ids = [metadata(q)["id"] for q in queries]
        suite: list[dict[str, Any]] = [
            {
                "import": f"codeql-suites/{self.language}-{self.suite}.qls",
                "from": f"codeql/{self.language}-queries",
            }
        ]
        if ids:
            suite += [{"exclude": {"id": ids}}, {"queries": "."}]
        (root / "suite.qls").write_text(json.dumps(suite, indent=1))  # JSON is valid YAML
        config = root / "config.yml"
        config.write_text(
            json.dumps(
                {
                    "name": "OuroborosAST",
                    "disable-default-queries": True,
                    "queries": [{"uses": f"./{root.relative_to(workspace or target).as_posix()}/suite.qls"}],
                    "paths-ignore": _ignore_globs([*exclude, ACTION_DIR]),
                },
                indent=1,
            )
        )
        return config

    def compile_errors(self, text: str) -> list[str]:
        """Compiler errors for one query, empty when it compiles.

        A full compile, not ``--check-only``: optimising a data-flow query is the slow part of trying a
        proposal (over a minute), and CodeQL caches the result for the analyses that follow.
        """
        return self._compiled.get(text)

    def compile_all(self, texts: Sequence[str]) -> None:
        """Compile several queries ahead of their use."""
        self._compiled.put(texts)

    def _compile(self, batch: Sequence[str]) -> dict[str, list[str]]:
        with tempfile.TemporaryDirectory(prefix="ouroborosast-ql-") as tmp:
            # One pack each: two proposals can carry the same id, and so the same file name.
            files = [self.write_pack(Path(tmp) / str(n), [text])[0] for n, text in enumerate(batch)]
            args = ["--format=json", "--keep-going", f"--threads={self.threads}", *map(str, files)]
            if ram := _memory_share(2):
                args.insert(0, f"--ram={ram}")
            proc = self._run("query", "compile", *args, ok=(0, 1, 2))
            return {text: _compiler_messages(proc, f) for text, f in zip(batch, files, strict=True)}


def _compiler_messages(proc: subprocess.CompletedProcess[str], query: Path) -> list[str]:
    try:
        docs = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [] if proc.returncode == 0 else [(proc.stderr or proc.stdout)[-1500:].strip() or "compilation failed"]
    mine = [d for d in docs if Path(str(d.get("query", ""))).resolve() == query.resolve()]
    if not mine:  # fail closed: the compiler said nothing about this query
        return [(proc.stderr or "").strip()[-1500:] or "no compiler result for this query"]
    out = []
    for d in mine:
        for m in d.get("messages", []):
            if m.get("severity") == "ERROR":
                pos = m.get("position", {})
                out.append(f"line {pos.get('line')}, column {pos.get('column')}: {m.get('message')}")
        if not d.get("success", True) and not out:
            out.append("compilation failed")
    return out


# ---- upstream tests -----------------------------------------------------------------------


def fetch_upstream_tests(ref: str, language: str, dest: Path) -> Path:
    """Sparse, shallow fetch of the security query tests for the pinned CodeQL release (MIT)."""
    marker = dest / ".ouroborosast-ref"
    stamp = f"{ref} {language}"
    if marker.exists() and marker.read_text().strip() == stamp:
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=dest, check=True, capture_output=True, text=True)  # noqa: S603,S607

    git("init", "-q")
    git("remote", "add", "origin", TESTS_REPO)
    git("sparse-checkout", "set", "--no-cone", f"/{language}/ql/test/query-tests/Security/", "/LICENSE")
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", ref)
    git("checkout", "-q", "FETCH_HEAD")
    shutil.rmtree(dest / ".git", ignore_errors=True)
    marker.write_text(stamp + "\n")
    return dest


def upstream_tests(root: Path) -> dict[str, Path]:
    """Query path (``Security/CWE-079/ReflectedXss.ql``) -> the folder that tests it."""
    out: dict[str, Path] = {}
    for ref in sorted(root.rglob("*.qlref")):
        first = next((ln for ln in ref.read_text(errors="replace").splitlines() if ln.strip()), "")
        out.setdefault(first.removeprefix("query:").strip(), ref.parent)
    return out


_TEST_META = (".expected", ".qlref", ".ql", ".qll")


def _test_sources(folder: Path) -> list[Path]:
    return [p for p in sorted(folder.rglob("*")) if p.is_file() and p.suffix not in _TEST_META]


# ---- validation ---------------------------------------------------------------------------


@dataclass
class QueryValidator:
    """Same checks as ``validation.Validator``, on CodeQL databases."""

    cli: CodeQL
    target: Path
    db: Path
    work: Path
    exclude: Sequence[str]
    path_excludes: Mapping[str, Sequence[str]] = field(default_factory=dict)
    line_tolerance: int = 3
    baseline: Mapping[str, dict[str, Any]] = field(default_factory=dict)  # qid -> original rule
    _upstream: dict[str, tuple[Path, set[tuple[str, int]]]] = field(default_factory=dict)
    _upstream_lock: threading.Lock = field(default_factory=threading.Lock)
    _on_target: Batcher[list[Finding]] = field(init=False)

    def __post_init__(self) -> None:
        self._on_target = Batcher(self._scan_target)

    def _scan_target(self, texts: list[str]) -> dict[str, list[Finding]]:
        """Alerts of each query on the target. Results only carry the id, so queries sharing one take turns."""
        out: dict[str, list[Finding]] = {}
        while rest := [t for t in texts if t not in out]:
            turn = {str(metadata(t).get("id")): t for t in reversed(rest)}
            with tempfile.TemporaryDirectory(prefix="ouroborosast-ql-") as tmp:
                pack = self.cli.write_pack(Path(tmp) / "pack", list(turn.values()))
                doc = self.cli.analyze(self.db, pack, Path(tmp) / "out.sarif")
                path = Path(tmp) / "merged.sarif"
                path.write_text(json.dumps(merge_sarif([doc], self.target, set())), encoding="utf-8")
                found = load_findings(path, list(turn))
            out |= {text: [f for f in found if f.rule_id == qid] for qid, text in turn.items()}
        return out

    def _alerts(self, db: Path, root: Path, text: str) -> list[Finding]:
        with tempfile.TemporaryDirectory(prefix="ouroborosast-ql-") as tmp:
            doc = self.cli.analyze(db, self.cli.write_pack(Path(tmp) / "pack", [text]), Path(tmp) / "out.sarif")
            merged = merge_sarif([doc], root, set())
            path = Path(tmp) / "merged.sarif"
            path.write_text(json.dumps(merged), encoding="utf-8")
            return load_findings(path, [str(metadata(text).get("id"))])

    def _replay(self, rule: dict[str, Any]) -> list[Finding]:
        extra = [*self.exclude, *self.path_excludes.get(rule["id"], ())]
        return [
            f.model_copy(update={"source": "codeql"})
            for f in self._on_target.get(rule["ql"])
            if not is_excluded(Path(f.path), extra)
        ]

    def test(self, rule: dict[str, Any], test_code: str, test_ext: str) -> TestOutcome:
        with tempfile.TemporaryDirectory(prefix="ouroborosast-qltest-") as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / f"rule{normalise_ext(test_ext)}").write_text(test_code, encoding="utf-8")
            try:
                db = self.cli.create_db(src, Path(tmp) / "db")
                lines = [f.start_line for f in self._alerts(db, src, rule["ql"])]
            except CodeQLError as e:
                return TestOutcome(passed=False, errors=[str(e)[-1500:]])
        return check_annotations(test_code, rule["id"], lines)

    def _upstream_baseline(self, qid: str, folder: Path) -> tuple[Path, set[tuple[str, int]]]:
        """Database of the upstream test folder and the alerts the original query raises on it."""
        with self._upstream_lock:
            if qid not in self._upstream:
                d = self.work / "upstream" / re.sub(r"[^\w\-]", "_", qid)
                if d.exists():
                    shutil.rmtree(d)
                shutil.copytree(folder, d / "src", ignore=shutil.ignore_patterns(*(f"*{s}" for s in _TEST_META)))
                db = self.cli.create_db(d / "src", d / "db")
                alerts = self._alerts(db, d / "src", self.baseline[qid]["ql"])
                self._upstream[qid] = (db, {(f.path, f.start_line) for f in alerts})
            return self._upstream[qid]

    def upstream(self, qid: str, rule: dict[str, Any], folder: Path) -> TestOutcome | None:
        """The proposal must raise exactly the alerts the original query raises on its own tests.

        None when the original raises none there, since the folder then proves nothing.
        """
        try:
            db, want = self._upstream_baseline(qid, folder)
            if not want:
                return None
            got = {(f.path, f.start_line) for f in self._alerts(db, db.parent / "src", rule["ql"])}
        except CodeQLError as e:  # fail closed: the regression check could not run
            return TestOutcome(passed=False, errors=[str(e)[-1500:]])
        errors = [f"{p}:{n}: alert lost" for p, n in sorted(want - got)]
        errors += [f"{p}:{n}: new alert" for p, n in sorted(got - want)]
        return TestOutcome(
            passed=not errors,
            expected_lines=sorted(n for _, n in want),
            reported_lines=sorted(n for _, n in got),
            errors=errors[:20],
        )

    def _common(self, text: str) -> tuple[dict[str, Any] | None, ValidationReport]:
        rule, errors = parse_query(text, self.cli.language)
        report = ValidationReport(schema_valid=rule is not None and not errors, schema_errors=errors)
        if rule is not None and not errors:
            compile_errors = self.cli.compile_errors(rule["ql"])
            report.opengrep_valid = not compile_errors
            report.schema_errors += compile_errors[:10]
        return rule, report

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
        rule, report = self._common(rule_yaml)
        if rule is None:
            return None, report, []
        report.mutation = mutation_facts(current, rule)
        if not report.opengrep_valid or rule["id"] != qid:
            return rule, report, []
        try:
            after = self._replay(rule)
        except CodeQLError as e:
            report.schema_errors.append(f"replay failed: {e}")
            report.opengrep_valid = False
            return rule, report, []
        before_keys, after_keys = {f.key for f in previous}, {f.key for f in after}
        report.fps_removed = sorted(k for k in fp_keys if k in before_keys and k not in after_keys)
        report.tps_lost = sorted(k for k in before_keys - fp_keys if k not in after_keys)
        new = [f for f in after if f.key not in before_keys]
        report.new_findings = [f.key for f in new]
        report.proposal_tests = self.test(rule, test_code, test_ext)
        if upstream_test is not None:
            report.upstream_tests = self.upstream(qid, rule, upstream_test)
        return rule, report, new

    def new_rule(
        self, rule_yaml: str, test_code: str, test_ext: str, targets: Sequence[Candidate]
    ) -> tuple[dict[str, Any] | None, ValidationReport, list[Finding], list[Finding]]:
        rule, report = self._common(rule_yaml)
        if rule is None or not report.opengrep_valid:
            return rule, report, [], []
        try:
            hits = self._replay(rule)
        except CodeQLError as e:
            report.schema_errors.append(f"replay failed: {e}")
            report.opengrep_valid = False
            return rule, report, [], []
        report.proposal_tests = self.test(rule, test_code, test_ext)
        tol = self.line_tolerance
        spans = [
            s
            for c in targets
            for s in (
                c.locations or [Span(path=c.finding.path, start_line=c.finding.start_line, end_line=c.finding.end_line)]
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


# ---- prompt context -------------------------------------------------------------------------


def upstream_test_text(folder: Path, limit: int = 12_000) -> str:
    parts = [f"// ==== {p.relative_to(folder)}\n{p.read_text(errors='replace')}" for p in _test_sources(folder)]
    return "\n".join(parts)[:limit]


def library_context(text: str, library: Path | None, limit: int = 14_000) -> str:
    """Library modules a query imports for its data-flow configuration.

    A query file is often a few lines around ``XQuery.qll``; the sanitizer classes a tuned query
    extends live in ``XCustomizations.qll``, so the proposer has to see both.
    """
    if library is None:
        return ""
    parts: list[str] = []
    for mod in re.findall(r"^\s*(?:private\s+)?import\s+(semmle\.[\w.]+)", _code(text), re.M):
        base = library / Path(*mod.split("."))
        names = [base]
        if base.name.endswith("Query"):
            names.append(base.with_name(base.name.removesuffix("Query") + "Customizations"))
        for n in names:
            f = n.with_suffix(".qll")
            if f.is_file():
                rel = ".".join(f.relative_to(library).with_suffix("").parts)
                parts.append(f"// ==== import {rel}\n{f.read_text(encoding='utf-8')}")
    return "\n".join(parts)[:limit]
