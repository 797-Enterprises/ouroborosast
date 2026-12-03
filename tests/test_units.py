from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ouroborosast.config import HarnessConfig
from ouroborosast.llm import AnthropicLLM, ApiLimitReached, BudgetExceeded, LLMRefusal
from ouroborosast.matching import family, match
from ouroborosast.models import Candidate, Finding, IterationMetrics, TriageOutput, TriageRecord
from ouroborosast.policy import PolicyEngine
from ouroborosast.rules import Ruleset, mutation_facts, parse_single_rule
from ouroborosast.sarif import annotate, load_findings, resolve_rule_id

from .conftest import FIXTURES, OPA, OPENGREP, needs_opa, needs_opengrep

# ---- sarif -------------------------------------------------------------------------

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Opengrep",
                    "rules": [{"id": "tmp.x.javascript.xss.r1", "properties": {"tags": ["CWE-79: XSS", "security"]}}],
                }
            },
            "results": [
                {
                    "ruleId": "tmp.x.javascript.xss.r1",
                    "message": {"text": "bad"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.js"},
                                "region": {"startLine": 3, "endLine": 4, "snippet": {"text": "res.send(x)"}},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


def test_resolve_rule_id_prefers_longest_qualified_match() -> None:
    known = ["r1", "javascript.xss.r1", "javascript.other.r1"]
    assert resolve_rule_id("tmp.x.javascript.xss.r1", known) == "javascript.xss.r1"
    assert resolve_rule_id("unknown.rule", []) == "rule"


def test_load_and_annotate_sarif(tmp_path: Path) -> None:
    src = tmp_path / "in.sarif"
    src.write_text(json.dumps(SARIF))
    [f] = load_findings(src, ["javascript.xss.r1"])
    assert (f.rule_id, f.path, f.start_line, f.end_line, f.cwe) == ("javascript.xss.r1", "app.js", 3, 4, ["CWE-79"])

    t = TriageRecord(
        finding_key=f.key, verdict="false_positive", confidence=0.9, rationale="escaped", classification="fp"
    )
    out = tmp_path / "out.sarif"
    annotate(src, out, [f], {f.key: t}, ["javascript.xss.r1"])
    res = json.loads(out.read_text())["runs"][0]["results"][0]
    assert res["properties"]["ouroborosast"]["classification"] == "fp"
    assert res["properties"]["ouroborosast"]["fingerprint"] == f.fingerprint
    assert "suppressions" not in res  # an LLM FP verdict alone annotates; only a ledger entry suppresses
    # Published ids are the stable qualified id, never the path-derived OpenGrep check_id.
    assert res["ruleId"] == "javascript.xss.r1"

    t.suppressed_by = "sup-123"
    annotate(src, out, [f], {f.key: t}, ["javascript.xss.r1"])
    res = json.loads(out.read_text())["runs"][0]["results"][0]
    assert res["suppressions"][0]["kind"] == "external"
    assert res["suppressions"][0]["justification"].startswith("sup-123")


def test_fingerprint_survives_line_moves_not_code_changes() -> None:
    from ouroborosast.sarif import fingerprint

    a = fingerprint("r", "a.js", "res.send(x)", 0)
    assert a == fingerprint("r", "a.js", "res.send(x)\n", 0)  # whitespace-insensitive, no line number
    assert a != fingerprint("r", "a.js", "res.send(y)", 0)  # code changed
    assert a != fingerprint("r", "a.js", "res.send(x)", 1)  # second identical match in the file
    assert a != fingerprint("r", "b.js", "res.send(x)", 0)


def test_confidence_is_clamped() -> None:
    assert TriageRecord(finding_key="k", verdict="uncertain", confidence=7, rationale="").confidence == 1.0


# ---- rules -------------------------------------------------------------------------


def test_ruleset_qualifies_duplicate_ids(tmp_path: Path) -> None:
    base = tmp_path / "baseline"
    for sub in ("ejs", "pug"):
        d = base / "xss" / sub
        d.mkdir(parents=True)
        (d / "r.yaml").write_text(
            "rules:\n- id: dup\n  languages: [regex]\n  severity: WARNING\n  message: m\n  pattern-regex: x\n"
        )
    rs = Ruleset.load(tmp_path)
    assert sorted(rs.ids) == ["xss.ejs.dup", "xss.pug.dup"]
    eff = rs.materialise(tmp_path / "eff")
    assert (eff / "xss" / "ejs" / "dup.yaml").exists()
    assert (eff / "xss" / "pug" / "dup.yaml").exists()


def test_fixture_baseline_finds_upstream_test() -> None:
    rs = Ruleset.load(FIXTURES / "rules")
    e = rs.entries["javascript.xss.naive-res-send"]
    assert e.upstream_test is not None and e.upstream_test.suffix == ".js"


def test_override_write_and_reload(tmp_path: Path) -> None:
    import shutil

    shutil.copytree(FIXTURES / "rules", tmp_path / "rules")
    rs = Ruleset.load(tmp_path / "rules")
    qid = "javascript.xss.naive-res-send"
    rule = dict(rs.entries[qid].rule, message="tuned")
    rs.write_override(qid, rule, "// ruleid: naive-res-send\nx", ".js")
    again = Ruleset.load(tmp_path / "rules")
    assert again.entries[qid].origin == "override"
    assert again.entries[qid].baseline_rule is not None
    with pytest.raises(ValueError, match="keep the rule id"):
        rs.write_override(qid, dict(rule, id="renamed"), "", ".js")


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("rules:\n- id: a\n  message: m\n  severity: ERROR\n  languages: [js]\n  pattern: x\n", True),
        ("rules: []", False),
        ("not: a rule", False),
        ("rules:\n- id: 'bad id!'\n  message: m\n  severity: ERROR\n  languages: [js]\n", False),
        (": : :", False),
    ],
)
def test_parse_single_rule(text: str, ok: bool) -> None:
    rule, errors = parse_single_rule(text)
    assert (rule is not None and not errors) is ok


def test_mutation_facts() -> None:
    before = {
        "id": "r",
        "severity": "ERROR",
        "languages": ["js"],
        "metadata": {"cwe": ["CWE-79: x"]},
        "pattern": "f($X)",
    }
    narrowed = {
        **{k: v for k, v in before.items() if k != "pattern"},
        "patterns": [{"pattern": "f($X)"}, {"pattern-not": "f(1)"}],
    }
    m = mutation_facts(before, narrowed)
    assert m["negative_constraints_added"] == ["f(1)"]
    assert not m["positive_patterns_removed"] and not m["severity_downgraded"]

    widened = {
        **before,
        "severity": "INFO",
        "languages": [],
        "paths": {"exclude": ["x"]},
        "metadata": {},
        "pattern": "g()",
    }
    m = mutation_facts(before, widened)
    assert m["severity_downgraded"] and m["languages_removed"] == ["js"] and m["paths_exclude_added"]
    assert m["cwe_removed"] == ["CWE-79"] and m["positive_patterns_removed"] == ["f($X)"]
    assert mutation_facts(before, before)["unchanged"]


# ---- matching & metrics ------------------------------------------------------------


def _f(path: str, line: int, cwe: str, source: str = "opengrep") -> Finding:
    return Finding(rule_id="r", path=path, start_line=line, end_line=line, cwe=[cwe], source=source)  # type: ignore[arg-type]


def test_cwe_families() -> None:
    assert family("CWE-79") == family("CWE-80")
    assert family("CWE-89") == family("CWE-943")
    assert family("CWE-78") != family("CWE-79")
    assert family(None) == "unknown"


def test_match_requires_location_and_related_cwe() -> None:
    og = [_f("a.js", 10, "CWE-79"), _f("a.js", 30, "CWE-78")]
    near = Candidate(finding=_f("a.js", 12, "CWE-80", "llm"), title="", description="", confidence=1)
    wrong_class = Candidate(finding=_f("a.js", 10, "CWE-89", "llm"), title="", description="", confidence=1)
    far = Candidate(finding=_f("a.js", 20, "CWE-79", "llm"), title="", description="", confidence=1)
    match([near, wrong_class, far], og, tolerance=3)
    assert near.covered_by == [og[0].key]
    assert wrong_class.covered_by == []
    assert far.covered_by == []


def test_metrics() -> None:
    triage = [
        TriageRecord(finding_key=str(i), verdict="true_positive", confidence=1, rationale="", classification=c)
        for i, c in enumerate(["tp", "tp", "tp", "fp", "review"])
    ]
    confirmed = TriageRecord(finding_key="c", verdict="true_positive", confidence=1, rationale="", classification="tp")
    cands = [
        Candidate(finding=_f("a.js", 1, "CWE-78", "llm"), title="", description="", confidence=1, verified=confirmed),
        Candidate(
            finding=_f("a.js", 2, "CWE-78", "llm"),
            title="",
            description="",
            confidence=1,
            verified=confirmed,
            covered_by=["x"],
        ),
    ]
    m = IterationMetrics.compute(0, triage, cands)
    assert (m.true_positives, m.false_positives, m.review, m.false_negatives) == (3, 1, 1, 1)
    assert m.fp_rate == 0.25 and m.fn_rate == 0.25


# ---- policy engine -----------------------------------------------------------------


@needs_opa
def test_policy_engine_overrides_and_log(tmp_path: Path) -> None:
    log = tmp_path / "decisions.jsonl"
    pe = PolicyEngine(Path("policy"), OPA or "opa", overrides={"fp_rate_max": 0.5}, decision_log=log)
    d = pe.loop(
        {
            "iteration": 0,
            "max_iterations": 3,
            "previous_accepted": 0,
            "open_targets": 1,
            "metrics": {"fp_rate": 0.4, "fn_rate": 0.0},
        }
    )
    assert d == {"continue": False, "reason": "converged"}
    ev = {"sanitization_found": "yes", "attack_feasible": "unsure", "evidence_level": "strong"}
    got = pe.classifications(
        [
            {"key": "a", "verdict": "false_positive", "confidence": 0.99, **ev},
            {"key": "b", "verdict": "false_positive", "confidence": 0.99},  # no evidence: stays visible
        ]
    )
    assert got == {"a": "fp", "b": "review"}
    assert len(log.read_text().splitlines()) == 2


# ---- llm client --------------------------------------------------------------------


class _Messages:
    def __init__(self, resp: Any) -> None:
        self.resp = resp
        self.kwargs: list[dict[str, Any]] = []

    async def parse(self, **kwargs: Any) -> Any:
        self.kwargs.append(kwargs)
        return self.resp


def _client(resp: Any) -> Any:
    return SimpleNamespace(beta=SimpleNamespace(messages=_Messages(resp)))


def _resp(stop: str = "end_turn", parsed: Any = None) -> Any:
    return SimpleNamespace(
        stop_reason=stop,
        stop_details=SimpleNamespace(category="cyber") if stop == "refusal" else None,
        parsed_output=parsed,
        usage=SimpleNamespace(
            input_tokens=1000, output_tokens=500, cache_read_input_tokens=200, cache_creation_input_tokens=0
        ),
        model="claude-sonnet-5-5",
    )


async def test_llm_caches_and_uses_configured_models(tmp_path: Path) -> None:
    cfg = HarnessConfig(work_dir=tmp_path, judge_model="claude-opus-5-5")
    client = _client(_resp(parsed=TriageOutput(verdicts=[])))
    llm = AnthropicLLM(cfg, client=client)
    for _ in range(2):
        await llm.structured(role="worker", task="t", system="s", user="u", schema=TriageOutput)
    await llm.structured(role="judge", task="j", system="s", user="u", schema=TriageOutput)
    calls = client.beta.messages.kwargs
    assert [c["model"] for c in calls] == ["claude-sonnet-5-5", "claude-opus-5-5"]
    assert calls[0]["fallbacks"] == "default"
    assert calls[0]["output_config"] == {"effort": "high"}
    assert llm.usage.cache_hits == 1 and llm.usage.calls == 2


async def test_proposals_are_cached_within_a_run_only(tmp_path: Path) -> None:
    cfg = HarnessConfig(work_dir=tmp_path)
    client = _client(_resp(parsed=TriageOutput(verdicts=[])))
    first, second = AnthropicLLM(cfg, client=client), AnthropicLLM(cfg, client=client)
    for llm in (first, first, second):  # one run asks twice, the next run once
        for task in ("tune", "author", "sanitizer", "triage", "judge:tune"):
            await llm.structured(role="worker", task=task, system="s", user=task, schema=TriageOutput)
    assert first.usage.cache_hits == 5 and first.usage.calls == 5
    # Next run: triage and the judge replay; proposals are asked for afresh.
    assert second.usage.cache_hits == 2 and second.usage.calls == 3


async def test_llm_refusal_and_budget(tmp_path: Path) -> None:
    cfg = HarnessConfig(work_dir=tmp_path, max_cost_usd=0.0)
    llm = AnthropicLLM(cfg, client=_client(_resp("refusal")))
    with pytest.raises(BudgetExceeded):
        await llm.structured(role="worker", task="t", system="s", user="u", schema=TriageOutput)
    cfg.max_cost_usd = 10
    with pytest.raises(LLMRefusal, match="cyber"):
        await llm.structured(role="worker", task="t", system="s", user="u", schema=TriageOutput)


def _api_error(cls: Any, status: int, message: str) -> Any:
    import httpx2

    req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    body = {"type": "error", "error": {"type": "invalid_request_error", "message": message}}
    return cls(f"Error code: {status} - {body}", response=httpx2.Response(status, request=req), body=body)


class _Raising(_Messages):
    async def parse(self, **kwargs: Any) -> Any:
        self.kwargs.append(kwargs)
        raise self.resp


async def test_llm_account_limit_stops_and_fails_fast(tmp_path: Path) -> None:
    import anthropic

    msg = "You have reached your specified API usage limits. You will regain access on 2027-01-01 at 00:00 UTC."
    client = SimpleNamespace(beta=SimpleNamespace(messages=_Raising(_api_error(anthropic.BadRequestError, 400, msg))))
    llm = AnthropicLLM(HarnessConfig(work_dir=tmp_path), client=client)
    for user in ("u1", "u2"):
        with pytest.raises(ApiLimitReached, match="regain access on 2027-01-01"):
            await llm.structured(role="worker", task="scan", system="s", user=user, schema=TriageOutput)
    assert len(client.beta.messages.kwargs) == 1  # second call never reached the API

    other = _api_error(anthropic.BadRequestError, 400, "messages: field required")
    llm = AnthropicLLM(
        HarnessConfig(work_dir=tmp_path), client=SimpleNamespace(beta=SimpleNamespace(messages=_Raising(other)))
    )
    with pytest.raises(anthropic.BadRequestError):  # an ordinary bad request is still a bug, not a stop
        await llm.structured(role="worker", task="scan", system="s", user="u3", schema=TriageOutput)


def test_report_shows_early_stop_without_evaluations() -> None:
    from ouroborosast.loop import LoopResult
    from ouroborosast.report import render_markdown

    md = render_markdown(
        LoopResult(
            evaluations=[], proposals=[], candidates=[], stop_reason="api_limit", usage={}, stop_detail="usage limits"
        )
    )
    assert "> **Stopped early. Anthropic API account limit:** usage limits" in md
    assert "`api_limit` before any evaluation completed" in md


async def test_claude_code_backend_is_isolated_and_parses(tmp_path: Path) -> None:
    from ouroborosast.llm import ClaudeCodeLLM

    argv_log = tmp_path / "argv.json"
    stub = tmp_path / "claude"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "seen = {'argv': sys.argv[1:], 'stdin': sys.stdin.read(), 'cwd': os.getcwd()}\n"
        f"json.dump(seen, open({str(argv_log)!r}, 'w'))\n"
        "print(json.dumps({'is_error': False, 'structured_output': {'verdicts': []},"
        " 'usage': {'input_tokens': 10, 'output_tokens': 5}, 'total_cost_usd': 0.01}))\n"
    )
    stub.chmod(0o755)
    cfg = HarnessConfig(work_dir=tmp_path / "w", backend="claude-code", claude_bin=str(stub))
    llm = ClaudeCodeLLM(cfg)
    out = await llm.structured(role="judge", task="j", system="SYS", user="USER PROMPT", schema=TriageOutput)
    assert out == TriageOutput(verdicts=[])
    seen = json.loads(argv_log.read_text())
    argv = seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5"  # judge role -> judge model
    assert argv[argv.index("--tools") + 1] == ""
    assert argv[argv.index("--setting-sources") + 1] == ""
    assert {"--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"} <= set(argv)
    assert seen["stdin"] == "USER PROMPT"  # prompt goes over stdin, not argv
    assert not list(Path(seen["cwd"]).iterdir())  # runs in an empty directory
    assert llm.usage.cost_usd == pytest.approx(0.01)
    # second identical call is served from cache
    await llm.structured(role="judge", task="j", system="SYS", user="USER PROMPT", schema=TriageOutput)
    assert llm.usage.cache_hits == 1


async def test_claude_code_backend_error_is_refusal(tmp_path: Path) -> None:
    from ouroborosast.llm import ClaudeCodeLLM

    stub = tmp_path / "claude"
    stub.write_text('#!/bin/sh\ncat >/dev/null\necho \'{"is_error": true, "result": "not logged in"}\'\n')
    stub.chmod(0o755)
    llm = ClaudeCodeLLM(HarnessConfig(work_dir=tmp_path / "w", claude_bin=str(stub)))
    with pytest.raises(LLMRefusal, match="not logged in"):
        await llm.structured(role="worker", task="t", system="s", user="u", schema=TriageOutput)


@needs_opengrep
def test_rule_tests_pass_with_qualified_dotted_names(tmp_path: Path) -> None:
    """Regression: OpenGrep can't pair `ouroborosast.x.yaml` with `ouroborosast.x.js`; test() stages them."""
    from ouroborosast.opengrep import OpenGrep

    src = FIXTURES / "proposals" / "author"
    rule = tmp_path / "ouroborosast.express-command-injection.yaml"
    test = tmp_path / "ouroborosast.express-command-injection.js"
    rule.write_text((src / "rule.yaml").read_text())
    test.write_text((src / "rule.js").read_text())
    out = OpenGrep(OPENGREP or "opengrep").test(rule, test)
    assert out.passed, out.errors
    assert out.expected_lines == [4, 8]


# ---- RIFT ----------------------------------------------------------------------------

RIFT_JSON = {
    "findings": [
        {
            "title": "OS command injection via ping host",
            "severity": "critical",
            "description": "req.query.host reaches exec() unescaped.",
            "locations": [
                {"file_path": "app.js", "from_line": 19, "to_line": 19},
                {"file_path": "app.js", "from_line": 2, "to_line": 2},
            ],
            "fix_plan": "use execFile",
        },
        {
            "title": "Something in tests",
            "severity": "low",
            "description": "x",
            "locations": [{"file_path": "node_modules/x.js", "from_line": 1, "to_line": 1}],
            "fix_plan": "",
        },
    ]
}


def test_rift_json_and_sarif_load(tmp_path: Path) -> None:
    from ouroborosast import rift

    (tmp_path / "app.js").write_text("\n".join(f"line {i}" for i in range(1, 30)))
    j = tmp_path / "rift.sarif"  # RIFT JSON saved with a .sarif name: detected by content
    j.write_text(json.dumps(RIFT_JSON))
    [c] = rift.load(j, tmp_path, ["node_modules"])
    assert c.reviewer == "rift" and c.finding.severity == "ERROR"
    assert [(s.path, s.start_line) for s in c.locations] == [("app.js", 19), ("app.js", 2)]
    assert c.finding.cwe == []  # RIFT gives no CWE; the verifier assigns one

    sarif = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Rift", "rules": [{"id": "r1", "properties": {"tags": ["CWE-89"]}}]}},
                  "results": [{"ruleId": "r1", "level": "error", "message": {"text": "SQL injection in login."},
                               "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.js"},
                                                                   "region": {"startLine": 5, "endLine": 6}}}]}]}],
    }  # fmt: skip
    s = tmp_path / "real.sarif"
    s.write_text(json.dumps(sarif))
    [c2] = rift.load(s, tmp_path, [])
    assert c2.finding.cwe == ["CWE-89"] and c2.finding.start_line == 5


def test_coverage_uses_every_cited_location() -> None:
    from ouroborosast.models import Span

    og = [_f("lib/auth.js", 40, "CWE-287")]
    cand = Candidate(
        finding=_f("routes/login.js", 10, "CWE-287", "llm"),
        locations=[
            Span(path="routes/login.js", start_line=10, end_line=12),
            Span(path="lib/auth.js", start_line=39, end_line=41),
        ],
        title="", description="", confidence=1,
    )  # fmt: skip
    match([cand], og, tolerance=3)
    assert cand.covered_by == [og[0].key]


def test_compare_matches_across_reviewers() -> None:
    from ouroborosast.compare import same_issue
    from ouroborosast.models import Span

    def cand(path: str, line: int, cwe: str, extra: list[Span] | None = None) -> Candidate:
        f = _f(path, line, cwe, "llm")
        return Candidate(finding=f, locations=[Span(path=path, start_line=line, end_line=line), *(extra or [])],
                         title="t", description="", confidence=1)  # fmt: skip

    rift = cand("server.js", 300, "", [Span(path="routes/login.js", start_line=34, end_line=40)])
    llm = cand("routes/login.js", 36, "CWE-89")
    assert same_issue(rift, llm)  # RIFT has no CWE: location decides; the second location matches
    assert not same_issue(cand("a.js", 10, "CWE-79"), cand("a.js", 11, "CWE-78"))  # different class
    assert not same_issue(cand("a.js", 10, "CWE-79"), cand("a.js", 40, "CWE-79"))  # too far apart


def test_sanitizer_export_visibility() -> None:
    from ouroborosast.snyk import _is_exported

    assert _is_exported("esc", ".js", "function esc(s) {}\nmodule.exports = { esc, other }")
    assert _is_exported("esc", ".ts", "export function esc(s: string) {}")
    assert _is_exported("esc", ".js", "exports.esc = (s) => s")
    assert not _is_exported("esc", ".js", "function esc(s) { return s }\nfunction main() { esc(1) }")
    assert not _is_exported("_esc", ".py", "")
    assert _is_exported("anything", ".php", "")


def test_rules_report_marks_changes_and_escapes(workspace: HarnessConfig, tmp_path: Path) -> None:
    import subprocess

    from ouroborosast.rules import Ruleset
    from ouroborosast.rules_report import render_html, render_markdown, write

    rules = workspace.rules_dir

    def git(*a: str) -> None:
        subprocess.run(["git", "-C", str(rules), *a], check=True, capture_output=True)

    git("init", "-q")
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "add", "-A")
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "seed")

    rs = Ruleset.load(rules)
    rule = {
        "id": "ouroborosast.demo-<script>",
        "message": "user input reaches <b>eval</b>",
        "severity": "ERROR",
        "languages": ["javascript"],
        "metadata": {"cwe": ["CWE-95: Eval Injection"]},
        "mode": "taint",
        "pattern-sources": [{"pattern": "req.query"}],
        "pattern-sinks": [{"pattern": "eval(...)"}],
        "pattern-sanitizers": [{"pattern": "toSafeExpr(...)"}],
    }
    rs.write_custom(rule, "// ruleid: ouroborosast.demo-<script>\neval(req.query.x)\n", ".js")
    run = tmp_path / "run.json"
    run.write_text(
        json.dumps(
            {
                "stop_reason": "converged",
                "usage": {
                    "cost_basis": "price-table estimate", "calls": 3, "cache_hits": 1, "input_tokens": 1000,
                    "cache_read_tokens": 500, "cache_write_tokens": 0, "output_tokens": 400, "cost_usd": 1.5,
                    "by_model": {"claude-opus-5-5": {"calls": 1, "input_tokens": 400, "output_tokens": 100,
                                                     "cost_usd": 1.0}},
                    "by_task": {"triage": {"calls": 2, "input_tokens": 600, "output_tokens": 300, "cost_usd": 0.5}},
                    "by_iteration": [{"iteration": 1, "calls": 3, "input_tokens": 1000, "output_tokens": 400,
                                      "cost_usd": 1.5}],
                },
                "proposals": [
                    {
                        "accepted": True,
                        "rule_id": "ouroborosast.demo-<script>",
                        "summary": "closes an FN",
                        "judge": {"decision": "approve", "posture_impact": "improves", "overfitting_risk": "low",
                                  "rationale": "sound"},
                        "validation": {"fps_removed": [], "tps_lost": []},
                    }
                ],
            }
        )
    )  # fmt: skip
    cat = write(workspace, tmp_path / "out", run_report=run, run_tests=False)
    card = next(r for r in cat.rules if r.origin == "custom")
    assert card.change == "new" and card.test_file and card.why == "closes an FN sound"
    assert card.sanitizers and card.added_sanitizers  # a custom rule has no upstream to compare with
    page = render_html(cat)
    assert "<b>eval</b>" not in page and "&lt;b&gt;eval&lt;/b&gt;" in page
    assert "new in this run" in page and "converged" in page
    md = render_markdown(cat)
    assert "| new | `ouroborosast.demo-<script>` | custom | ERROR | n/a |" in md
    assert "**$1.50** estimated · **3** API calls (+1 from harness cache) · **1,500** input tokens" in md
    assert "| `claude-opus-5-5` | 1 | 400 | 100 | $1.00 | 67% |" in md and "| `iteration 1` |" in md
    assert "Run cost" in page and "$1.50" in page
    assert (tmp_path / "out" / "rules.html").is_file() and (tmp_path / "out" / "rules.json").is_file()


def test_callee_context_shows_first_party_helpers(tmp_path: Path) -> None:
    from ouroborosast.callees import callee_context

    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "enc.js").write_text(
        "var MAP = {\n  '<': '&lt;'\n};\n\nfunction toEntities(v) {\n"
        "  return String(v).split('').map(c => MAP[c] || c).join('');\n}\n"
        "module.exports = { toEntities: toEntities };\n"
    )
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "i.js").write_text("function send(a) {}\n")
    (tmp_path / "app.js").write_text(
        "var enc = require('./lib/enc');\nfunction local(x) { return x; }\n"
        "app.get('/', function (req, res) {\n  res.send('<p>' + enc.toEntities(local(req.query.q)) + '</p>');\n});\n"
    )
    (tmp_path / "svc.py").write_text("def clean(v):\n    return int(v)\n\nprint(clean(input()))\n")

    ctx = callee_context(tmp_path, "app.js", {4}, (1, 5))
    assert "definition of toEntities" in ctx and "var MAP = {" in ctx  # helper plus the table it reads
    assert "definition of send" not in ctx  # library code (node_modules) is never resolved
    assert "definition of local" not in ctx  # already inside the excerpt shown
    assert "BEGIN REPOSITORY CONTENT" in ctx  # framed as untrusted data
    py = callee_context(tmp_path, "svc.py", {4}, (4, 4))
    assert "definition of clean" in py and "return int(v)" in py
    assert callee_context(tmp_path, "app.js", {1}, (2, 2)) == ""


def test_sanitizer_agent_sees_helper_module(tmp_path: Path) -> None:
    import asyncio

    from ouroborosast import agents
    from ouroborosast.models import SanitizerOutput

    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "enc.js").write_text(
        "function toEntities(v) {\n  return v;\n}\nmodule.exports = { toEntities };\n"
    )
    (tmp_path / "app.js").write_text(
        "var enc = require('./lib/enc');\nres.send('<p>' + enc.toEntities(req.query.q));\n"
    )
    seen: list[str] = []

    class Capture:
        async def structured(self, *, role: str, task: str, system: str, user: str, schema: type[Any], **_: Any) -> Any:
            seen.append(user)
            raise LLMRefusal("stop")

    f = Finding(
        rule_id="snyk:javascript/XSS", path="app.js", start_line=2, end_line=2, message="xss", flow=["app.js:2"]
    )
    with pytest.raises(LLMRefusal):
        asyncio.run(agents.sanitizer(Capture(), tmp_path, [f], {}, 10))  # type: ignore[arg-type]
    assert 'path="lib/enc.js"' in seen[0] and "module.exports" in seen[0]
    assert SanitizerOutput  # schema import stays used


def test_snyk_sanitizer_rule_keys_are_normalised(tmp_path: Path) -> None:
    from ouroborosast.models import SanitizerOutput
    from ouroborosast.snyk import check

    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "enc.js").write_text(
        "function toEntities(v) {\n  return v;\n}\nmodule.exports = { toEntities };\n"
    )
    (tmp_path / "app.js").write_text("var enc = require('./lib/enc');\nres.send(enc.toEntities(req.query.q));\n")
    f = Finding(
        rule_id="snyk:javascript/XSS", path="app.js", start_line=2, end_line=2, message="xss", flow=["app.js:2"]
    )
    out = SanitizerOutput(
        feasible=True, reasoning="", function_name="toEntities", fully_qualified_name="lib.enc.toEntities",
        defined_in="lib/enc.js", rule_keys=["javascript/XSS", "snyk:javascript/XSS", "XSS"], clears=[0],
    )  # fmt: skip
    res = check(tmp_path, out, [f], [])
    assert res.rule_keys_match and out.rule_keys == ["XSS"]
    out.rule_keys = ["javascript/Sqli"]
    assert not check(tmp_path, out, [f], []).rule_keys_match  # still no broader than the findings


# ---- logic flaws, closed targets, Snyk ignores, code scanning ----------------------


def test_logic_flaws_are_not_counted_as_false_negatives() -> None:
    confirmed = TriageRecord(finding_key="c", verdict="true_positive", confidence=1, rationale="", classification="tp")
    cands = [
        Candidate(finding=_f("a.js", 1, "CWE-639", "llm"), title="", description="", confidence=1, verified=confirmed),
        Candidate(finding=_f("a.js", 2, "CWE-78", "llm"), title="", description="", confidence=1, verified=confirmed),
    ]
    tp = [TriageRecord(finding_key="t", verdict="true_positive", confidence=1, rationale="", classification="tp")]
    m = IterationMetrics.compute(0, tp, cands, logic_cwes={639})
    assert (m.false_negatives, m.logic_flaws) == (1, 1)
    assert IterationMetrics.compute(0, tp, cands).false_negatives == 2


def test_closed_targets_reopen_on_new_evidence_or_expiry(tmp_path: Path) -> None:
    from datetime import date, timedelta

    from ouroborosast.closed_targets import ClosedTarget, ClosedTargets, digest

    path = tmp_path / "closed-targets.yaml"
    today = date(2026, 12, 1)
    ct = ClosedTargets.load(path)
    ev = digest(["b", "a"])
    assert ev == digest(["a", "b"])
    ct.record("tune:r1", ev, "proposer: not tunable -   needs\ntype info", today, ttl_days=30)
    assert ct.save() and not ct.save()  # second save: nothing changed
    ct = ClosedTargets.load(path)
    assert ct.closed("tune:r1", ev, today) is not None
    assert ct.entries["tune:r1"].reason == "proposer: not tunable - needs type info"
    assert ct.closed("tune:r1", digest(["a", "b", "c"]), today) is None
    assert ct.closed("tune:r1", ev, today + timedelta(days=31)) is None
    ct.prune(today + timedelta(days=31))
    assert ct.save() and "tune:r1" not in ClosedTargets.load(path).entries

    # Entries from before refusal-only memory (judge rejections) are ignored and pruned.
    ct.entries["tune:r2"] = ClosedTarget(
        target="tune:r2", digest=ev, reason="judge did not approve", closed_at="2026-12-01", expires_at="2027-01-30"
    )
    assert ct.closed("tune:r2", ev, today) is None
    ct.prune(today)
    assert "tune:r2" not in ct.entries


def test_snyk_ignore_proposals_merge_and_drop_ignored(tmp_path: Path) -> None:
    import yaml

    from ouroborosast.snyk import IgnoreProposal, save_ignore_proposals

    def prop(fid: str, line: int) -> IgnoreProposal:
        return IgnoreProposal(
            finding_id=fid, rule_id="javascript/XSS", path="app.js", line=line, reason="escaped",
            fp_reason="sanitized_or_encoded", confidence=0.9, proposed_at="2026-12-01", evidence="run 1",
        )  # fmt: skip

    path = tmp_path / "snyk-ignores.yaml"
    assert not save_ignore_proposals(path, [], set())  # nothing to write, no empty file
    assert save_ignore_proposals(path, [prop("b", 9), prop("a", 3)], set())
    assert not save_ignore_proposals(path, [prop("a", 3)], set())
    assert path.read_text().startswith("#")
    assert [e["finding_id"] for e in yaml.safe_load(path.read_text())["ignores"]] == ["a", "b"]
    assert save_ignore_proposals(path, [], {"a"})  # now ignored in Snyk: drop it
    assert [e["finding_id"] for e in yaml.safe_load(path.read_text())["ignores"]] == ["b"]


class _FakeAlerts:
    def __init__(self, alerts: list[dict[str, Any]]) -> None:
        self.data = alerts
        self.patches: list[tuple[int, dict[str, Any]]] = []

    def alerts(self, state: str, ref: str | None, tool: str | None) -> Any:
        return iter([a for a in self.data if a["state"] == state])

    def update(self, number: int, body: dict[str, Any]) -> None:
        self.patches.append((number, body))


def _alert(n: int, state: str, line: int, category: str = "ouroborosast-opengrep", note: str = "") -> dict[str, Any]:
    return {
        "number": n, "state": state, "rule": {"id": "javascript.xss.r1"}, "dismissed_comment": note,
        "most_recent_instance": {"category": category, "location": {"path": "app.js", "start_line": line}},
    }  # fmt: skip


def test_dismiss_alerts_follows_the_ledger(tmp_path: Path) -> None:
    from ouroborosast.code_scanning import MARK, comment, sync

    doc = json.loads(json.dumps(SARIF))
    res = doc["runs"][0]["results"][0]
    res["ruleId"] = "javascript.xss.r1"
    res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "sup-1: " + "x" * 600}]
    unsup = json.loads(json.dumps(res))
    del unsup["suppressions"]
    unsup["locations"][0]["physicalLocation"]["region"]["startLine"] = 7
    doc["runs"][0]["results"].append(unsup)
    sarif = tmp_path / "gated.sarif"
    sarif.write_text(json.dumps(doc))

    api = _FakeAlerts([
        _alert(1, "open", 3),                       # suppressed: dismiss
        _alert(2, "open", 3, category="other"),     # another upload: leave
        _alert(3, "dismissed", 7, note=f"{MARK} ledger: sup-9"),  # ours, no longer suppressed: reopen
        _alert(4, "dismissed", 7, note="won't fix"),  # dismissed by a person: leave
    ])  # fmt: skip
    out = sync(api, sarif, "refs/heads/master", category="ouroborosast-opengrep")  # type: ignore[arg-type]
    assert (out.dismissed, out.reopened) == ([1], [3])
    [(n, body), (m, reopen)] = api.patches
    assert n == 1 and body["dismissed_reason"] == "false positive"
    assert len(body["dismissed_comment"]) <= 280 and body["dismissed_comment"].startswith(MARK)
    assert (m, reopen) == (3, {"state": "open"})
    assert len(comment("y" * 1000)) == 280

    api = _FakeAlerts([_alert(1, "open", 3)])
    assert sync(api, sarif, None, dry_run=True).dismissed == [1] and not api.patches  # type: ignore[arg-type]


def test_rule_path_excludes_apply_to_the_written_copy_only(tmp_path: Path) -> None:
    import yaml

    rules = tmp_path / "rules" / "custom"
    rules.mkdir(parents=True)
    (rules / "r.yaml").write_text(
        "rules:\n- id: ev\n  languages: [javascript]\n  severity: ERROR\n  message: m\n"
        "  pattern: eval($X)\n  paths:\n    exclude: [vendor/]\n"
    )
    rs = Ruleset.load(tmp_path / "rules")
    out = rs.materialise(tmp_path / "eff", {"ev": ["data/", "lib/startup/"]})
    [written] = yaml.safe_load((out / "custom" / "ev.yaml").read_text())["rules"]
    assert written["paths"]["exclude"] == ["vendor/", "data/", "lib/startup/"]
    assert rs.get("ev").rule["paths"]["exclude"] == ["vendor/"]  # type: ignore[union-attr]
