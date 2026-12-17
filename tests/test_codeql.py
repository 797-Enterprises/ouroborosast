"""CodeQL engine: query parsing and guardrails, the loop on a scripted CLI, and real CodeQL when installed."""

from __future__ import annotations

import json
import shutil
import threading
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

from ouroborosast import codeql as cq
from ouroborosast.config import HarnessConfig
from ouroborosast.engines import CodeQLEngine
from ouroborosast.gate import run_gate
from ouroborosast.loop import Harness, LoopResult
from ouroborosast.models import Candidate, Finding, QueryAuthorOutput, QueryTuneOutput
from ouroborosast.opengrep import OpenGrep
from ouroborosast.policy import PolicyEngine
from ouroborosast.rules import dump_rule
from ouroborosast.suppressions import Ledger

from .conftest import CODEQL, FakeLLM, needs_codeql, needs_opa, needs_opengrep, stub_codeql, stub_query

XSS = "js/reflected-xss"
CMD = "ouroborosast/exec-from-request"
QUERY = stub_query(XSS, r"res\.send\('<h1>")


def _rule(text: str) -> dict[str, object]:
    rule, errors = cq.parse_query(text, "javascript")
    assert rule is not None and not errors, errors
    return rule


# ---- queries as rules --------------------------------------------------------------------


def test_parse_query_reads_metadata() -> None:
    rule = _rule(QUERY)
    assert rule["id"] == XSS and rule["severity"] == "ERROR" and rule["mode"] == "problem"
    assert rule["metadata"]["cwe"] == ["CWE-79"]  # type: ignore[index]  # zero padding dropped, as policy expects
    assert dump_rule(rule) == QUERY


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        (" * @id js/reflected-xss\n", "", "@id"),
        ("@kind problem", "@kind metric", "@kind"),
        ("@problem.severity error", "@problem.severity fatal", "@problem.severity"),
        ("@id js/reflected-xss", "@id Reflected XSS", "@id"),
    ],
)
def test_parse_query_rejects_unusable_metadata(old: str, new: str, error: str) -> None:
    _, errors = cq.parse_query(QUERY.replace(old, new), "javascript")
    assert any(error in e for e in errors)


def test_metadata_after_code_does_not_count() -> None:
    _, errors = cq.parse_query("import javascript\n" + QUERY, "javascript")
    assert errors


@pytest.mark.parametrize(
    ("change", "fact"),
    [
        (lambda q: q.replace("7.8", "3.1"), "severity_downgraded"),
        (lambda q: q.replace("@problem.severity error", "@problem.severity warning"), "severity_downgraded"),
        (lambda q: q.replace("@tags security\n *       ", "@tags "), "severity_downgraded"),
        (lambda q: q.replace("cwe-079", "cwe-116"), "cwe_removed"),
        (lambda q: q + 'where not f.getFile().getBaseName() = "app.js"\n', "paths_changed"),
        (lambda q: q.replace("predicate match", "predicate other"), "positive_patterns_removed"),
        (lambda q: q.replace("js/reflected-xss", "js/other"), "id_changed"),
        (lambda q: q + "// only a comment\n", "unchanged"),
    ],
)
def test_mutation_facts_flag_what_policy_denies(change: object, fact: str) -> None:
    facts = cq.mutation_facts(_rule(QUERY), _rule(change(QUERY)))  # type: ignore[operator]
    assert facts[fact]


def test_additive_narrowing_raises_no_structural_fact() -> None:
    facts = cq.mutation_facts(_rule(QUERY), _rule(stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml")))
    denied = ("id_changed", "mode_changed", "severity_downgraded", "paths_changed", "cwe_removed", "unchanged")
    assert not any(facts[k] for k in (*denied, "positive_patterns_removed"))


def test_location_predicate_in_a_comment_is_ignored() -> None:
    facts = cq.new_query_facts(_rule(stub_query(CMD, "x", extra="// getFile() is not used\n")))
    assert facts["namespaced"] and not facts["has_paths"]


def test_annotations_are_strict() -> None:
    code = f"// ruleid: {XSS}\nbad()\n// ok: {XSS}\ngood()\nother()\n"
    assert cq.check_annotations(code, XSS, [2]).passed
    assert not cq.check_annotations(code, XSS, []).passed  # missed
    assert not cq.check_annotations(code, XSS, [2, 4]).passed  # fires on the safe case
    assert not cq.check_annotations(code, XSS, [2, 5]).passed  # fires on an unannotated line
    assert not cq.check_annotations("good()\n", XSS, []).passed  # proves nothing


def test_merge_sarif_replaces_overridden_results_and_decodes_paths(tmp_path: Path) -> None:
    (tmp_path / "[id]").mkdir()
    (tmp_path / "[id]" / "a b.js").write_text("one\ntwo\n")
    (tmp_path / "vendored.js").write_text("one\n")

    def doc(rid: str, uri: str, line: int) -> dict[str, object]:
        loc = {"physicalLocation": {"artifactLocation": {"uri": uri, "index": 3}, "region": {"startLine": line}}}
        rules = [{"id": rid, "defaultConfiguration": {"level": "warning"}}]
        res = {"ruleId": rid, "ruleIndex": 0, "locations": [loc]}
        return {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": rules}}, "results": [res, res]}]}

    base = [doc("js/a", "%5Bid%5D/a%20b.js", 1), doc("js/b", "%5Bid%5D/a%20b.js", 2), doc("js/c", "vendored.js", 1)]
    merged = {"runs": [r for d in base for r in d["runs"]]}  # type: ignore[attr-defined]
    out = cq.merge_sarif([merged, doc("js/a", "%5Bid%5D/a%20b.js", 2)], tmp_path, {"js/a"}, ["vendored.js"])
    results = out["runs"][0]["results"]
    got = [(r["ruleId"], r["locations"][0]["physicalLocation"]["region"]["startLine"], r["level"]) for r in results]
    assert got == [("js/b", 2, "warning"), ("js/a", 2, "warning")]  # overridden, excluded and duplicate results gone
    phys = results[0]["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"] == {"uri": "[id]/a b.js"}
    assert phys["region"]["snippet"]["text"] == "two"


def test_licence_must_be_stated(tmp_path: Path) -> None:
    cli = cq.CodeQL(binary=stub_codeql(tmp_path, {}))
    with pytest.raises(cq.CodeQLError, match="codeql_license"):
        cli.create_db(tmp_path, tmp_path / "db")


def test_secrets_do_not_reach_the_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub = tmp_path / "codeql"
    stub.write_text("#!/usr/bin/env python3\nimport os\nprint(sorted(os.environ))\n")
    stub.chmod(0o755)
    for k in ("ANTHROPIC_API_KEY", "SNYK_TOKEN", "GITHUB_TOKEN", "HARMLESS"):
        monkeypatch.setenv(k, "x")
    seen = cq.CodeQL(binary=str(stub)).version()
    assert "HARMLESS" in seen
    assert not any(k in seen for k in ("ANTHROPIC_API_KEY", "SNYK_TOKEN", "GITHUB_TOKEN"))


# ---- the loop on a scripted CLI ----------------------------------------------------------


@pytest.fixture
def stubbed(workspace: HarnessConfig, tmp_path: Path) -> HarnessConfig:
    """CodeQL reports both XSS lines (one is escaped: an FP) and misses the exec() (an FN)."""
    workspace.codeql_bin = stub_codeql(tmp_path, {"CWE-079/ReflectedXss.ql": QUERY})
    workspace.codeql_license = "open-source"
    workspace.scanners = ["opengrep", "codeql"]
    folder = workspace.codeql_tests_dir / "javascript" / "Security" / "ReflectedXss"
    folder.mkdir(parents=True)
    (folder / "ReflectedXss.qlref").write_text("query: Security/CWE-079/ReflectedXss.ql\npostprocess: x.ql\n")
    (folder / "ReflectedXss.expected").write_text("")
    (folder / "t.js").write_text("res.send('<h1>' + req.query.x);\nok();\n")
    return workspace


TEST_XSS = f"""// ruleid: {XSS}
res.send('<h1>' + req.query.a + '</h1>');
// ok: {XSS}
res.send('<h1>' + escapeHtml(req.query.a) + '</h1>');
"""
TEST_CMD = f"""// ruleid: {CMD}
exec('ping ' + req.query.host);
// ok: {CMD}
exec('uptime');
"""


def _tune(text: str | None = None) -> QueryTuneOutput:
    return QueryTuneOutput(
        can_tune=True, reasoning="escaped", summary="skip escaped values", test_code=TEST_XSS,
        rule_yaml=text or stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml"),
    )  # fmt: skip


def _author(text: str | None = None) -> QueryAuthorOutput:
    return QueryAuthorOutput(
        feasible=True, feasibility_reasoning="taint", summary="exec taint", test_code=TEST_CMD,
        rule_yaml=text or stub_query(CMD, r"exec\(.*req", cwe="078"),
    )  # fmt: skip


async def _run(cfg: HarnessConfig, llm: FakeLLM) -> LoopResult:
    return await Harness(cfg, llm, OpenGrep(cfg.opengrep_bin), PolicyEngine(cfg.policy_dir, cfg.opa_bin)).run()


@needs_opengrep
@needs_opa
async def test_loop_tunes_and_authors_queries(stubbed: HarnessConfig, tmp_path: Path) -> None:
    llm = FakeLLM(stubbed.target, query_tune=_tune(), query_author=_author())
    result = await _run(stubbed, llm)

    first, last = result.codeql_evaluations[0].metrics, result.codeql_evaluations[-1].metrics
    assert (first.false_positives, first.false_negatives) == (1, 1)
    assert (last.false_positives, last.false_negatives) == (0, 0)
    assert result.engine_stops["codeql"] == "converged"
    # OpenGrep had no proposals to accept, so it did not converge and the run must not claim it did.
    assert result.engine_stops["opengrep"] != "converged" and result.stop_reason != "converged"
    assert result.evaluations[-1].metrics.false_negatives == 1

    accepted = {(p.engine, p.kind) for p in result.proposals if p.accepted}
    assert accepted == {("codeql", "tune"), ("codeql", "new_rule")}
    tune = next(p for p in result.proposals if p.engine == "codeql" and p.kind == "tune")
    assert tune.validation is not None and tune.validation.upstream_tests is not None
    assert tune.validation.upstream_tests.passed and tune.validation.upstream_tests.expected_lines == [1]
    d = stubbed.codeql_rules_dir
    assert {p.name for p in d.rglob("*.*")} == {
        "js_reflected-xss.ql", "js_reflected-xss.js",
        "ouroborosast_exec-from-request.ql", "ouroborosast_exec-from-request.js",
    }  # fmt: skip
    # The database and the baseline suite are built once, whatever the number of iterations.
    calls = (tmp_path / "calls.txt").read_text().splitlines()
    assert calls.count("resolve queries") == 1
    assert llm.calls.count("scan") == 1 and "judge:tune:codeql" in llm.calls

    sarif = json.loads(result.codeql_sarif.read_text())  # type: ignore[union-attr]
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {XSS, CMD}
    assert all("ouroborosast" in r["properties"] for r in sarif["runs"][0]["results"])


@needs_opengrep
@needs_opa
async def test_reports_cover_codeql(stubbed: HarnessConfig) -> None:
    from ouroborosast.report import write_reports
    from ouroborosast.rules_report import collect

    result = await _run(stubbed, FakeLLM(stubbed.target, query_tune=_tune(), query_author=_author()))
    jpath, mpath = write_reports(stubbed, result)
    assert "**CodeQL:** `converged`" in mpath.read_text()
    assert json.loads(jpath.read_text())["codeql_metrics"][-1]["false_negatives"] == 0
    page = (jpath.parent / "report.html").read_text()
    assert "<h2>CodeQL</h2>" in page and "CodeQL new rule" in page
    assert LoopResult.model_validate_json((jpath.parent / "run.json").read_text()).codeql_evaluations

    cards = {c.qid: c for c in collect(stubbed).rules}
    assert cards[XSS].origin == "override" and cards[XSS].test_passed
    assert cards[XSS].baseline_yaml == QUERY
    assert cards[CMD].origin == "custom" and cards[CMD].test_passed
    run = json.loads((jpath.parent / "run.json").read_text())  # what the action passes: accepted queries included
    assert all(c.why for c in collect(stubbed, run).rules)
    stubbed.codeql_bin = "no-such-codeql"  # still listed, untested, where CodeQL is missing
    assert {c.qid: c.test_passed for c in collect(stubbed).rules} == {XSS: None, CMD: None}


@needs_opengrep
@needs_opa
@pytest.mark.parametrize(
    ("query", "reason"),
    [
        (stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml|req.query.x"), "upstream regression tests"),
        (stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml|name"), "true positive"),
        (stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml", extra="predicate p() { f.getFile() }\n"), "paths"),
        (stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml").replace("7.8", "1.0"), "severity downgraded"),
        (stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml", extra="BROKEN\n"), "the engine rejected the rule"),
        (stub_query("js/else", r"res\.send\('<h1>", unless="escapeHtml"), "rule id changed"),
    ],
)  # fmt: skip
async def test_bad_tunes_are_denied_even_when_the_judge_approves(
    stubbed: HarnessConfig, query: str, reason: str
) -> None:
    stubbed.max_iterations = 1
    result = await _run(stubbed, FakeLLM(stubbed.target, query_tune=_tune(query)))
    tune = next(p for p in result.proposals if p.engine == "codeql" and p.kind == "tune")
    assert not tune.accepted and tune.decision is not None
    assert any(reason in r for r in tune.decision.reasons), tune.decision.reasons
    assert not (stubbed.codeql_rules_dir / "overrides").exists()


@needs_opengrep
@needs_opa
async def test_compile_error_gets_a_repair(stubbed: HarnessConfig) -> None:
    broken = stub_query(CMD, r"exec\(.*req", cwe="078", extra="BROKEN\n")
    fixed = stub_query(CMD, r"exec\(.*req", cwe="078")
    llm = FakeLLM(stubbed.target, query_author=_author(broken), query_repair=fixed)
    result = await _run(stubbed, llm)
    assert "repair:codeql" in llm.calls
    assert any(p.accepted and p.rule_id == CMD for p in result.proposals)


@needs_opengrep
@needs_opa
async def test_refused_author_target_is_remembered_per_engine(stubbed: HarnessConfig) -> None:
    await _run(stubbed, FakeLLM(stubbed.target, query_tune=_tune()))
    closed = {c["target"] for c in yaml.safe_load(stubbed.closed_targets_path.read_text())["closed"]}
    assert any(t.startswith("author:codeql:") for t in closed)
    assert any(t.startswith("author:F") for t in closed)


@needs_opengrep
@needs_opa
async def test_unusable_codeql_stops_the_run_before_any_model_call(stubbed: HarnessConfig) -> None:
    stubbed.codeql_license = ""
    llm = FakeLLM(stubbed.target)
    with pytest.raises(cq.CodeQLError):
        await _run(stubbed, llm)
    assert llm.calls == []


@needs_opengrep
@needs_opa
async def test_gate_counts_codeql_applies_the_ledger_and_fails_closed(stubbed: HarnessConfig) -> None:
    policy = PolicyEngine(stubbed.policy_dir, stubbed.opa_bin)
    res = run_gate(stubbed, policy)
    assert any(XSS in b for b in res.blocking) and not res.passed
    assert any(p.name == "codeql-gated.sarif" for p in res.sarif)

    # An FP the proposer calls untunable reaches the ledger under its CodeQL id, and pruning keeps it.
    result = await _run(stubbed, FakeLLM(stubbed.target))
    [entry] = [e for e in Ledger.load(stubbed.suppressions_path).entries.values() if e.rule_id == XSS]
    assert entry.fingerprint in {f.fingerprint for f in result.final_findings}
    ledger = Ledger.load(stubbed.suppressions_path)
    ledger.entries[entry.fingerprint].status = "active"
    ledger.save()
    after = run_gate(stubbed, policy)
    assert after.suppressed == 1 and after.total == res.total

    stubbed.codeql_bin = "no-such-codeql"
    failed = run_gate(stubbed, policy)
    assert not failed.passed and any("CodeQL was requested but did not run" in r for r in failed.reasons)


@needs_opengrep
@needs_opa
async def test_results_from_codeql_action_replace_our_own_scans(stubbed: HarnessConfig, tmp_path: Path) -> None:
    """The action builds the database and runs the queries; the harness must neither repeat nor trust blindly."""
    cli = cq.CodeQL(binary=stubbed.codeql_bin, license="open-source")
    policy = PolicyEngine(stubbed.policy_dir, stubbed.opa_bin)
    own = run_gate(stubbed, policy)

    db = cli.create_db(stubbed.target, tmp_path / "action" / "javascript")
    stubbed.codeql_db, stubbed.codeql_sarif = db, tmp_path / "javascript.sarif"
    cli.analyze(db, [cli.suite_spec], stubbed.codeql_sarif)
    (tmp_path / "calls.txt").unlink()
    given = run_gate(stubbed, policy)
    assert (given.total, given.blocking) == (own.total, own.blocking)
    assert "database" not in (tmp_path / "calls.txt").read_text()

    result = await _run(stubbed, FakeLLM(stubbed.target, query_tune=_tune(), query_author=_author()))
    assert result.engine_stops["codeql"] == "converged"

    # The tuned queries are saved now, and this file does not include them: not a clean result.
    stale = run_gate(stubbed, policy)
    assert not stale.passed and any("CodeQL was requested but did not run" in r for r in stale.reasons)
    stubbed.codeql_sarif = tmp_path / "missing.sarif"
    assert any("CodeQL was requested but did not run" in r for r in run_gate(stubbed, policy).reasons)


def test_action_config_swaps_overridden_queries(tmp_path: Path) -> None:
    cli = cq.CodeQL()
    config = cli.write_action_config(tmp_path, [QUERY, stub_query(CMD, "exec")], ["dist"])
    root = config.parent
    assert root.parent == tmp_path
    doc = yaml.safe_load(config.read_text())
    assert doc["disable-default-queries"] and {"dist", "**/dist", root.name} <= set(doc["paths-ignore"])
    assert doc["queries"] == [{"uses": f"./{root.name}/suite.qls"}]
    baseline, exclude, ours = yaml.safe_load((root / "suite.qls").read_text())
    assert baseline["import"] == "codeql-suites/javascript-security-extended.qls"
    assert exclude == {"exclude": {"id": [XSS, CMD]}} and ours == {"queries": "."}
    assert {p.name for p in root.glob("*.ql")} == {"js_reflected-xss.ql", "ouroborosast_exec-from-request.ql"}

    sub = tmp_path / "_target"
    nested = yaml.safe_load(cli.write_action_config(sub, [], workspace=tmp_path).read_text())
    assert nested["queries"] == [{"uses": f"./_target/{root.name}/suite.qls"}]

    cli.write_action_config(tmp_path, [])
    assert yaml.safe_load((root / "suite.qls").read_text()) == [baseline]


def test_waiting_queries_compile_in_one_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cli = cq.CodeQL(binary=stub_codeql(tmp_path, {}))
    batches: list[int] = []
    started, release = threading.Event(), threading.Event()
    real = cli._compile

    def slow(batch: Sequence[str]) -> dict[str, list[str]]:
        batches.append(len(batch))
        started.set()
        release.wait(10)
        return real(batch)

    monkeypatch.setattr(cli._compiled, "work", slow)
    monkeypatch.setattr(cli._compiled, "gather_s", 0)
    broken = stub_query("ouroborosast/b", "x", extra="BROKEN")
    # Two proposals can share an id without overwriting each other's file or errors.
    texts = [stub_query("ouroborosast/a", "x"), broken, stub_query("ouroborosast/b", "y"), QUERY]
    with ThreadPoolExecutor(4) as pool:
        first = pool.submit(cli.compile_errors, texts[0])
        started.wait(10)
        rest = [pool.submit(cli.compile_errors, t) for t in texts[1:]]
        while len(cli._compiled._waiting) < 3:
            time.sleep(0.01)
        release.set()
        assert first.result() == []
        assert [bool(r.result()) for r in rest] == [True, False, False]
    assert batches == [1, 3]
    assert cli.compile_errors(broken) and batches == [1, 3]


def test_one_failing_query_does_not_fail_its_batch() -> None:
    def work(batch: list[str]) -> dict[str, str]:
        if "bad" in batch:
            raise cq.CodeQLError("bad query")
        return {k: k.upper() for k in batch}

    b = cq.Batcher(work, gather_s=0.2)
    with ThreadPoolExecutor(3) as pool:
        a, bad, c = (pool.submit(b.get, k) for k in ("a", "bad", "c"))
        assert (a.result(10), c.result(10)) == ("A", "C")
        with pytest.raises(cq.CodeQLError, match="bad query"):
            bad.result(10)


def test_queries_scanned_together_keep_their_own_alerts(stubbed: HarnessConfig, tmp_path: Path) -> None:
    cli = cq.CodeQL(binary=stubbed.codeql_bin, license="open-source")
    db = cli.create_db(stubbed.target, tmp_path / "db")
    val = cq.QueryValidator(cli, stubbed.target, db, tmp_path / "w", [])
    narrow = stub_query(XSS, r"res\.send\('<h1>", unless="escapeHtml")  # same id as QUERY
    command = stub_query(CMD, r"exec\(.*req")
    found = val._scan_target([QUERY, narrow, command])
    assert [len(found[q]) for q in (QUERY, narrow, command)] == [2, 1, 1]
    assert {f.rule_id for f in found[QUERY]} == {XSS}


def test_a_query_keeps_its_file_name_everywhere(stubbed: HarnessConfig, tmp_path: Path) -> None:
    """The compilation cache depends on it: a new name means compiling the query again."""
    cli = cq.CodeQL()
    alone = cli.write_pack(tmp_path / "one", [QUERY])
    together = cli.write_pack(tmp_path / "all", [stub_query(CMD, "exec"), QUERY])
    assert alone[0].name == together[1].name == "js_reflected-xss.ql"


def test_opengrep_prompts_are_untouched_by_codeql() -> None:
    from ouroborosast import prompts
    from ouroborosast.engines import CODEQL_KIT, OPENGREP_KIT

    assert OPENGREP_KIT.triage is prompts.TRIAGE and OPENGREP_KIT.suffix == ""
    for text in (CODEQL_KIT.triage, CODEQL_KIT.judge, CODEQL_KIT.tune, CODEQL_KIT.author):
        assert "OpenGrep" not in text and "CodeQL" in text


# ---- real CodeQL -------------------------------------------------------------------------

APP = """const express = require('express');
const { exec } = require('child_process');
const app = express();

// Single-quotes a value for a POSIX shell. CodeQL has no model of it, so /safe is a false positive.
function shellQuote(s) {
  return "'" + String(s).split("'").join("'\\''") + "'";
}

app.get('/safe', (req, res) => {
  exec('ping -c 1 ' + shellQuote(req.query.host), () => res.end());
});

app.get('/bad', (req, res) => {
  exec('ping -c 1 ' + req.query.host, () => res.end());
});

app.get('/audit', (req, res) => {
  auditLog.record(req.query.note);
  res.end();
});
"""
SANITIZER = """import semmle.javascript.security.dataflow.CommandInjectionCustomizations

/** The result of a call to a POSIX shell quoting function. */
private class ShellQuoted extends CommandInjection::Sanitizer {
  ShellQuoted() { this.(DataFlow::CallNode).getCalleeName() = "shellQuote" }
}

from"""
AUTHORED = """/**
 * @name Request data written to the audit log
 * @description Unvalidated request data reaches the audit log. Validate it first.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision medium
 * @id ouroborosast/audit-log-injection
 * @tags security
 *       external/cwe/cwe-117
 */

import javascript

module AuditConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    sink = any(DataFlow::MethodCallNode c | c.getMethodName() = "record").getArgument(0)
  }
}

module AuditFlow = TaintTracking::Global<AuditConfig>;

import AuditFlow::PathGraph

from AuditFlow::PathNode source, AuditFlow::PathNode sink
where AuditFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Audit entry depends on $@.", source.getNode(), "request data"
"""


@needs_codeql
def test_real_codeql_scan_tune_and_author(tmp_path: Path) -> None:
    """Compiles and runs real queries: an override clears the FP only, and a new query closes a miss."""
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.js").write_text(APP)
    (target / "vendor").mkdir()
    shutil.copy(target / "app.js", target / "vendor" / "copy.js")
    cfg = HarnessConfig(
        target=target, rules_dir=tmp_path / "rules", work_dir=tmp_path / "work", scanners=["opengrep", "codeql"],
        codeql_bin=CODEQL or "codeql", codeql_license="open-source",
    )  # fmt: skip
    eng = CodeQLEngine(lambda: cfg)
    qs = eng.load()
    _, found = eng.scan(qs, tmp_path / "out")
    cmd = [f for f in found if f.rule_id == "js/command-line-injection"]
    assert {f.path for f in found} == {"app.js"}  # vendor/ excluded
    assert [f.start_line for f in cmd] == [11, 15] and cmd[0].flow and cmd[0].cwe == ["CWE-78", "CWE-88"]

    entry = qs.entries["js/command-line-injection"]
    assert "abstract class Sanitizer" in eng.context(entry.rule)  # the proposer sees what to extend
    test = (
        "const express = require('express'); const cp = require('child_process'); const app = express();\n"
        'function shellQuote(s) { return "\'" + s.split("\'").join("\'\\\\\'\'") + "\'"; }\n'
        "app.get('/', (req, res) => {\n"
        "  // ruleid: js/command-line-injection\n  cp.exec('ping ' + req.query.h);\n"
        "  // ok: js/command-line-injection\n  cp.exec('ping ' + shellQuote(req.query.h));\n});\n"
    )
    val = eng.validator()
    text = entry.rule["ql"].replace("from", SANITIZER, 1)
    rule, report, new = val.tune(entry.qid, entry.rule, text, test, ".js", None, cmd, {cmd[0].key})
    assert rule is not None and report.opengrep_valid, report.schema_errors
    assert report.fps_removed == [cmd[0].key] and not report.tps_lost and not new
    assert report.proposal_tests is not None and report.proposal_tests.passed, report.proposal_tests
    qs.write_override(entry.qid, rule, test, ".js")

    miss = Finding(rule_id="llm:CWE-117", path="app.js", start_line=19, end_line=19, source="llm")
    test = (
        "const express = require('express'); const app = express();\napp.get('/', (req, res) => {\n"
        "  // ruleid: ouroborosast/audit-log-injection\n  log.record(req.query.n);\n"
        "  // ok: ouroborosast/audit-log-injection\n  log.record('started');\n});\n"
    )
    cand = Candidate(finding=miss, title="t", description="d", confidence=0.9)
    rule, report, on_target, others = val.new_rule(AUTHORED, test, ".js", [cand])
    assert rule is not None and report.targeted_hit and on_target and not others, report
    assert report.proposal_tests is not None and report.proposal_tests.passed, report.proposal_tests
    qs.write_custom(rule, test, ".js")

    _, after = eng.scan(eng.load(), tmp_path / "out")
    assert [f.start_line for f in after if f.rule_id == "js/command-line-injection"] == [15]
    assert [f.start_line for f in after if f.rule_id == "ouroborosast/audit-log-injection"] == [19]
    assert {f.key for f in found} - {f.key for f in after} == {cmd[0].key}  # nothing else changed

    assert eng.errors(text.replace("getCalleeName", "getCalleeNam"))  # compiler errors come back readable
