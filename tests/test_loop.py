"""End-to-end loop against the fixture project with real OpenGrep + OPA and a fake LLM."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from ouroborosast.config import HarnessConfig
from ouroborosast.loop import Harness
from ouroborosast.models import Finding, JudgeOutput, RuleAuthorOutput, RuleTuneOutput
from ouroborosast.opengrep import OpenGrep
from ouroborosast.policy import PolicyEngine, PolicyError
from ouroborosast.rules import Ruleset

from .conftest import FakeLLM, needs_opa, needs_opengrep, proposal

pytestmark = [needs_opengrep, needs_opa]

QID = "javascript.xss.naive-res-send"


def _harness(cfg: HarnessConfig, llm: FakeLLM) -> Harness:
    return Harness(cfg, llm, OpenGrep(cfg.opengrep_bin), PolicyEngine(cfg.policy_dir, cfg.opa_bin))


def _good_tune() -> RuleTuneOutput:
    y, t = proposal("tune")
    return RuleTuneOutput(
        can_tune=True, reasoning="exclude escaped values", rule_yaml=y, test_code=t, summary="skip escapeHtml()"
    )


def _good_author() -> RuleAuthorOutput:
    y, t = proposal("author")
    return RuleAuthorOutput(
        feasible=True, feasibility_reasoning="taint", rule_yaml=y, test_code=t, summary="exec taint"
    )


async def test_loop_tunes_fp_and_closes_fn(workspace: HarnessConfig) -> None:
    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    result = await _harness(workspace, llm).run()

    first, last = result.evaluations[0].metrics, result.evaluations[-1].metrics
    assert (first.false_positives, first.false_negatives) == (1, 1)
    assert (last.false_positives, last.false_negatives) == (0, 0)
    assert result.stop_reason == "converged"

    accepted = {p.kind for p in result.proposals if p.accepted}
    assert accepted == {"tune", "new_rule"}
    rs = Ruleset.load(workspace.rules_dir)
    assert rs.entries[QID].origin == "override"
    assert rs.entries["ouroborosast.express-command-injection"].origin == "custom"
    assert (workspace.rules_dir / "overrides" / f"{QID}.js").exists()
    assert result.final_sarif is not None and result.final_sarif.exists()
    # The independent scan runs once and is reused across iterations.
    assert llm.calls.count("scan") == 1


async def test_judge_approval_cannot_override_guardrails(workspace: HarnessConfig) -> None:
    """A rule that 'removes the FP' by excluding the file is rejected even when the judge approves."""
    y, t = proposal("tune")
    rule = yaml.safe_load(y)["rules"][0]
    rule["paths"] = {"exclude": ["app.js"]}
    bad = RuleTuneOutput(can_tune=True, reasoning="", rule_yaml=yaml.safe_dump({"rules": [rule]}), test_code=t)
    workspace.max_iterations = 1
    result = await _harness(workspace, FakeLLM(workspace.target, tune=bad)).run()

    tune = next(p for p in result.proposals if p.kind == "tune")
    assert not tune.accepted
    assert tune.decision is not None
    assert any("paths" in r for r in tune.decision.reasons)
    assert any("true positive" in r for r in tune.decision.reasons)  # the TP in app.js is lost too
    assert Ruleset.load(workspace.rules_dir).entries[QID].origin == "baseline"


async def test_judge_veto_blocks_valid_change(workspace: HarnessConfig) -> None:
    def veto(_user: str) -> JudgeOutput:
        return JudgeOutput(
            decision="reject",
            posture_impact="degrades",
            overfitting_risk="high",
            generalizes=False,
            concerns=["escapeHtml name is repo-specific"],
            rationale="no",
        )

    workspace.max_iterations = 1
    llm = FakeLLM(workspace.target, tune=_good_tune(), judge=veto)
    result = await _harness(workspace, llm).run()
    tune = next(p for p in result.proposals if p.kind == "tune")
    assert tune.validation is not None and tune.validation.fps_removed  # deterministic checks passed
    assert not tune.accepted
    assert tune.decision is not None and "judge did not approve" in tune.decision.reasons


async def test_judge_rejections_are_not_remembered_across_runs(workspace: HarnessConfig) -> None:
    def veto(_user: str) -> JudgeOutput:
        return JudgeOutput(
            decision="reject", posture_impact="degrades", overfitting_risk="high", generalizes=False,
            concerns=[], rationale="no",
        )  # fmt: skip

    workspace.max_iterations = 2
    workspace.max_attempts_per_target = 1  # one rejection closes the target for this run
    await _harness(workspace, FakeLLM(workspace.target, tune=_good_tune(), judge=veto)).run()
    path = workspace.closed_targets_path
    closed = yaml.safe_load(path.read_text())["closed"] if path.exists() else []
    assert not any(c["target"].startswith("tune:") for c in closed)

    llm = FakeLLM(workspace.target, tune=_good_tune())
    result = await _harness(workspace, llm).run()
    assert any(p.kind == "tune" and p.accepted for p in result.proposals)  # retried, and it got through


async def test_rule_breaking_upstream_tests_is_rejected_without_judge(workspace: HarnessConfig) -> None:
    """Dropping the positive pattern kills the upstream `ruleid:` case; the judge is never asked."""
    y, t = proposal("tune")
    rule = yaml.safe_load(y)["rules"][0]
    rule["patterns"][0]["pattern"] = '$RES.send("..." + $X.nothing + "...")'
    bad = RuleTuneOutput(can_tune=True, reasoning="", rule_yaml=yaml.safe_dump({"rules": [rule]}), test_code=t)
    workspace.max_iterations = 1
    llm = FakeLLM(workspace.target, tune=bad)
    result = await _harness(workspace, llm).run()
    tune = next(p for p in result.proposals if p.kind == "tune")
    assert not tune.accepted
    assert "judge:tune" not in llm.calls
    assert tune.decision is not None
    assert "upstream regression tests no longer pass" in tune.decision.reasons


async def test_infeasible_fn_is_not_retried(workspace: HarnessConfig) -> None:
    llm = FakeLLM(
        workspace.target, tune=_good_tune(), author=RuleAuthorOutput(feasible=False, feasibility_reasoning="authz")
    )
    result = await _harness(workspace, llm).run()
    assert llm.calls.count("author") == 1
    assert result.stop_reason in {"stalled", "max_iterations"}
    assert result.evaluations[-1].metrics.false_negatives == 1


async def test_reports_and_cli(workspace: HarnessConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from ouroborosast.cli import app
    from ouroborosast.report import write_reports

    summary = workspace.work_dir / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    result = await _harness(workspace, llm).run()
    jpath, mpath = write_reports(workspace, result)
    doc = json.loads(jpath.read_text())
    assert doc["stop_reason"] == "converged"
    assert doc["config"]["model"] == "claude-sonnet-5-5"
    assert "Rule changes accepted (2)" in mpath.read_text()
    assert summary.read_text() == mpath.read_text()
    assert (jpath.parent / "report.html").read_text().startswith("<!doctype html>")
    assert doc["events"] and doc["events"][0]["phase"] == "run"

    monkeypatch.setenv("OUROBOROSAST_MODEL", "claude-haiku-5-5")
    out = CliRunner().invoke(app, ["show-config"])
    assert out.exit_code == 0
    assert json.loads(out.stdout)["model"] == "claude-haiku-5-5"


async def test_dry_run_runs_offline_and_changes_nothing(workspace: HarnessConfig) -> None:
    from ouroborosast.llm import DryRunLLM

    prompts = workspace.out_dir / "prompts"
    llm = DryRunLLM(workspace, prompts)
    result = await _harness(workspace, llm).run()  # type: ignore[arg-type]
    m = result.evaluations[0].metrics
    assert m.opengrep_findings == 2  # real OpenGrep ran
    assert m.false_positives == 0 and m.review == 2  # no verdicts -> findings stay visible
    assert not result.proposals
    assert not list((workspace.rules_dir / "overrides").glob("*.yaml"))
    saved = sorted(p.name for p in prompts.iterdir())
    assert any("triage" in n for n in saved) and any("scan" in n for n in saved)
    assert llm.usage.cost_usd > 0


async def test_html_report_escapes_untrusted_content(workspace: HarnessConfig) -> None:
    from ouroborosast.html_report import render_html
    from ouroborosast.models import RunEvent

    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    result = await _harness(workspace, llm).run()
    result.events.append(RunEvent(t=1, phase="triage", message="<script>alert(1)</script>"))
    result.proposals[0].summary = '<img src=x onerror="alert(1)">'
    page = render_html(workspace, result)
    assert "<script>alert" not in page
    assert "onerror=" not in page.replace("onerror=&quot;", "")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "ACCEPTED" in page and "<svg" in page
    assert "ouroborosast.express-command-injection" in page


async def test_usage_breakdown_and_rerender(workspace: HarnessConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from ouroborosast.cli import app
    from ouroborosast.report import write_reports

    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    result = await _harness(workspace, llm).run()
    u = result.usage
    assert u["calls"] == len(llm.calls)
    assert sum(t["calls"] for t in u["by_task"].values()) == u["calls"]
    assert sum(i["calls"] for i in u["by_iteration"]) == u["calls"]
    assert {"triage", "scan", "tune", "author"} <= set(u["by_task"])
    write_reports(workspace, result)
    page = (workspace.out_dir / "report.html").read_text()
    assert "Token usage and cost" in page and "By task" in page and "By iteration" in page

    # The saved run re-renders without scanning or calling a model.
    (workspace.out_dir / "report.html").unlink()
    monkeypatch.setenv("OUROBOROSAST_WORK_DIR", str(workspace.work_dir))
    out = CliRunner().invoke(app, ["render-report"])
    assert out.exit_code == 0, out.output
    assert "By task" in (workspace.out_dir / "report.html").read_text()


async def test_suppression_ledger_lifecycle(workspace: HarnessConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    """Untunable FP -> proposed (high-risk CWE needs a human) -> approved -> applied -> stale on code change."""
    from typer.testing import CliRunner

    from ouroborosast.cli import app
    from ouroborosast.report import write_reports
    from ouroborosast.suppressions import Ledger

    workspace.max_iterations = 1
    # Default fake proposer says the rule is not tunable; author declines the FN.
    result = await _harness(workspace, FakeLLM(workspace.target)).run()
    [out] = [o for o in result.suppression_outcomes if o.location == "app.js:11"]
    assert out.outcome == "human"  # CWE-79 is high-risk: a named approver is required
    ledger = Ledger.load(workspace.suppressions_path)
    [entry] = ledger.entries.values()
    assert entry.status == "proposed" and entry.approved_by is None
    write_reports(workspace, result)

    monkeypatch.setenv("OUROBOROSAST_WORK_DIR", str(workspace.work_dir))
    monkeypatch.setenv("OUROBOROSAST_RULES_DIR", str(workspace.rules_dir))
    monkeypatch.setenv("OUROBOROSAST_OPA_BIN", workspace.opa_bin)
    runner = CliRunner()
    assert runner.invoke(app, ["suppressions", "approve", "--all-proposed"]).exit_code != 0  # --by is mandatory
    ok = runner.invoke(app, ["suppressions", "approve", entry.id, "--by", "reviewer"])
    assert ok.exit_code == 0, ok.output
    assert Ledger.load(workspace.suppressions_path).entries[entry.fingerprint].status == "active"

    # Code moves down two lines: still suppressed, no triage verdict needed for it.
    src = workspace.target / "app.js"
    src.write_text("// header\n\n" + src.read_text())
    result = await _harness(workspace, FakeLLM(workspace.target)).run()
    m = result.evaluations[0].metrics
    assert m.suppressed == 1 and m.fp_rate_effective == 0.0
    sup = [t for t in result.evaluations[0].triage.values() if t.suppressed_by]
    assert sup and sup[0].suppressed_by == entry.id
    sarif = json.loads(result.final_sarif.read_text())  # type: ignore[union-attr]
    assert sum(1 for r in sarif["runs"][0]["results"] if r.get("suppressions")) == 1

    # The suppressed code changes: the entry goes stale and the finding is triaged again.
    src.write_text(src.read_text().replace("escapeHtml(req.query.name)", "escapeHtml(req.query.user)"))
    result = await _harness(workspace, FakeLLM(workspace.target)).run()
    assert result.evaluations[0].metrics.suppressed == 0
    assert {r.id: r.health for r in result.ledger_status}[entry.id] == "stale"


async def test_snyk_code_triage_coverage_and_sanitizer(workspace: HarnessConfig, tmp_path: Path) -> None:
    import yaml as _yaml

    from ouroborosast.models import SanitizerOutput

    from .conftest import snyk_sarif, stub_snyk

    # app.js:11 sends escapeHtml(...) (FP), app.js:15 sends raw input (TP); a Snyk-ignored result is skipped.
    sarif = snyk_sarif(
        [("javascript/XSS", 11, [10, 11]), ("javascript/XSS", 15, [14, 15]), ("javascript/HardcodedSecret", 3, [3])]
    )
    workspace.scanners = ["opengrep", "snyk-code"]
    workspace.snyk_bin = stub_snyk(tmp_path, sarif)
    workspace.max_iterations = 1
    san = SanitizerOutput(
        feasible=True, reasoning="escapeHtml encodes HTML metacharacters", function_name="escapeHtml",
        fully_qualified_name="app.escapeHtml", defined_in="app.js", sanitizer_type="flows_through_sanitizer",
        rule_keys=["XSS"], clears=[0],
    )  # fmt: skip
    llm = FakeLLM(workspace.target, sanitizer=san)
    result = await _harness(workspace, llm).run()

    assert result.snyk is not None
    assert len(result.snyk.findings) == 2 and result.snyk.ignored_in_snyk == 1
    m = result.snyk_metrics
    assert m is not None and (m.true_positives, m.false_positives) == (1, 1)
    assert m.false_negatives == 1  # exec() command injection: Snyk misses it in this fixture
    assert set(result.coverage) == {"both", "opengrep_only", "snyk_only", "neither"}

    [prop] = [p for p in result.sanitizers if p.accepted]
    assert prop.scanner == "snyk-code" and prop.clears_locations == ["app.js:11"]
    assert prop.evidence == "false positives"
    # Findings already ignored in Snyk are mined too; this one is rejected (rule keys don't match).
    [ign] = [p for p in result.sanitizers if not p.accepted]
    assert ign.rule_id == "snyk:javascript/HardcodedSecret"
    assert ign.evidence == "Snyk ignores"
    assert any("rule keys" in r for r in ign.decision_reasons)
    saved = _yaml.safe_load(workspace.sanitizers_path.read_text())["sanitizers"]
    assert saved[0]["fully_qualified_name"] == "app.escapeHtml" and saved[0]["status"] == "proposed"
    # The Snyk FP is not suppressed: a sanitizer proposal is the better fix.
    [o] = [o for o in result.suppression_outcomes if o.rule_id == "snyk:javascript/XSS"]
    assert o.outcome == "defer"
    assert (workspace.out_dir / "snyk-triaged.sarif").exists()


async def test_sanitizer_for_unrelated_function_is_rejected(workspace: HarnessConfig, tmp_path: Path) -> None:
    from ouroborosast.models import SanitizerOutput

    from .conftest import snyk_sarif, stub_snyk

    workspace.scanners = ["opengrep", "snyk-code"]
    workspace.snyk_bin = stub_snyk(tmp_path, snyk_sarif([("javascript/XSS", 11, [10, 11])]))
    workspace.max_iterations = 1
    bad = SanitizerOutput(
        feasible=True, reasoning="", function_name="String", fully_qualified_name="String",
        defined_in="app.js", sanitizer_type="any_usage_sanitizer", rule_keys=["XSS", "Sqli"], clears=[0],
    )  # fmt: skip
    llm = FakeLLM(workspace.target, sanitizer=bad)
    result = await _harness(workspace, llm).run()
    [prop] = result.sanitizers
    assert not prop.accepted
    assert "judge:sanitizer" not in llm.calls  # deterministic checks failed first
    assert any("no definition of String" in r for r in prop.decision_reasons)
    assert any("rule keys" in r for r in prop.decision_reasons)
    assert not workspace.sanitizers_path.exists()


async def test_rift_replaces_llm_review_and_drives_fn_rules(workspace: HarnessConfig, tmp_path: Path) -> None:
    rift_file = tmp_path / "rift.sarif"
    rift_file.write_text(
        json.dumps(
            {
                "findings": [
                    {"title": "OS command injection via ping host", "severity": "critical",
                     "description": "req.query.host reaches exec()", "fix_plan": "",
                     "locations": [{"file_path": "app.js", "from_line": 19, "to_line": 19},
                                   {"file_path": "app.js", "from_line": 2, "to_line": 2}]},
                    {"title": "Reflected XSS on /raw", "severity": "high", "description": "unescaped name",
                     "fix_plan": "", "locations": [{"file_path": "app.js", "from_line": 15, "to_line": 15}]},
                ]
            }
        )
    )  # fmt: skip
    workspace.independent_scanner = "rift"
    workspace.rift_results = rift_file
    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    result = await _harness(workspace, llm).run()

    assert "scan" not in llm.calls  # no raw LLM review
    assert llm.calls.count("classify:rift") == 2  # default: RIFT's verdict stands, LLM only assigns the CWE
    assert "verify:rift" not in llm.calls
    assert {c.reviewer for c in result.candidates} == {"rift"}
    first, last = result.evaluations[0].metrics, result.evaluations[-1].metrics
    assert first.llm_confirmed == 2 and first.false_negatives == 1  # XSS covered by OpenGrep; cmd-inj missed
    assert last.false_negatives == 0  # FN rule authored from the RIFT finding closes it
    assert any(p.kind == "new_rule" and p.accepted for p in result.proposals)


def test_gate_is_deterministic_and_uses_the_ledger(workspace: HarnessConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import date, timedelta

    from typer.testing import CliRunner

    from ouroborosast.cli import app
    from ouroborosast.gate import run_gate
    from ouroborosast.policy import PolicyEngine
    from ouroborosast.sarif import load_findings
    from ouroborosast.suppressions import Ledger, Suppression, entry_id

    policy = PolicyEngine(workspace.policy_dir, workspace.opa_bin)
    # Fixture rule is WARNING severity: default limits (ERROR 0, WARNING unlimited) pass.
    res = run_gate(workspace, policy)
    assert res.passed and res.counts["WARNING"] == 2 and res.suppressed == 0

    # Tighten the warning limit: now it fails...
    strict = PolicyEngine(workspace.policy_dir, workspace.opa_bin, overrides={"gate_max": {"ERROR": 0, "WARNING": 1}})
    assert not run_gate(workspace, strict).passed

    # ...until an approved ledger entry covers the escaped (FP) finding.
    sarif = workspace.out_dir / "gate" / "opengrep.sarif"
    [fp] = [f for f in load_findings(sarif, ["javascript.xss.naive-res-send"]) if f.start_line == 11]
    ledger = Ledger(workspace.suppressions_path)
    ledger.entries[fp.fingerprint] = Suppression(
        id=entry_id(fp.fingerprint), rule_id=fp.rule_id, fingerprint=fp.fingerprint, path=fp.path, line=11,
        status="active", justification="escaped", approved_by="reviewer", confidence=0.95,
        created_at=date.today().isoformat(), expires_at=(date.today() + timedelta(days=30)).isoformat(),
    )  # fmt: skip
    ledger.save()
    res = run_gate(workspace, strict)
    assert res.passed and res.suppressed == 1

    # A corrupt ledger fails closed: nothing is suppressed and the gate fails again.
    workspace.suppressions_path.write_text("suppressions: [ {not: valid")
    res = run_gate(workspace, strict)
    assert not res.passed and not res.ledger_ok and res.suppressed == 0

    # CLI exit codes: 0 pass, 1 fail.
    workspace.suppressions_path.unlink()
    for k, v in {
        "OUROBOROSAST_TARGET": str(workspace.target), "OUROBOROSAST_RULES_DIR": str(workspace.rules_dir),
        "OUROBOROSAST_WORK_DIR": str(workspace.work_dir), "OUROBOROSAST_OPA_BIN": workspace.opa_bin,
        "OUROBOROSAST_OPENGREP_BIN": workspace.opengrep_bin, "OUROBOROSAST_FETCH_BASELINE": "false",
    }.items():  # fmt: skip
        monkeypatch.setenv(k, v)
    assert CliRunner().invoke(app, ["gate"]).exit_code == 0


async def test_rift_full_adjudication_mode(workspace: HarnessConfig, tmp_path: Path) -> None:
    rift_file = tmp_path / "rift.json"
    finding = {
        "title": "OS command injection",
        "severity": "high",
        "description": "exec",
        "fix_plan": "",
        "locations": [{"file_path": "app.js", "from_line": 19, "to_line": 19}],
    }
    rift_file.write_text(json.dumps({"findings": [finding]}))
    workspace.independent_scanner, workspace.rift_results, workspace.rift_verify = "rift", rift_file, "adjudicate"
    workspace.max_iterations = 0
    llm = FakeLLM(workspace.target)
    result = await _harness(workspace, llm).run()
    assert llm.calls.count("verify:rift") == 1 and "classify:rift" not in llm.calls
    assert result.candidates[0].confirmed


async def test_opengrep_sanitizer_becomes_pattern_sanitizers(workspace: HarnessConfig) -> None:
    from ouroborosast.models import SanitizerOutput

    # Replace the fixture baseline with a taint rule: req.query -> res.send (FP at :11 via escapeHtml).
    base = workspace.rules_dir / "baseline" / "javascript" / "xss"
    for f in base.iterdir():
        f.unlink()
    (base / "taint-res-send.yaml").write_text(
        "rules:\n- id: taint-res-send\n  mode: taint\n  languages: [javascript]\n  severity: WARNING\n"
        "  message: request data reaches res.send\n"
        "  metadata: {cwe: ['CWE-79: XSS'], category: security}\n"
        "  pattern-sources: [{pattern: $REQ.query}]\n"
        "  pattern-sinks: [{pattern: $RES.send(...)}]\n"
    )
    (base / "taint-res-send.js").write_text(
        "function h(req, res) {\n  // ruleid: taint-res-send\n  res.send('<p>' + req.query.q);\n}\n"
    )
    workspace.max_iterations = 1
    san = SanitizerOutput(
        feasible=True, reasoning="escapeHtml encodes HTML metacharacters", function_name="escapeHtml",
        fully_qualified_name="app.escapeHtml", defined_in="app.js", clears=[0],
    )  # fmt: skip
    result = await _harness(workspace, FakeLLM(workspace.target, sanitizer=san)).run()

    [prop] = [p for p in result.sanitizers if p.scanner == "opengrep"]
    assert prop.accepted, prop.decision_reasons
    tune = next(p for p in result.proposals if p.summary.startswith("pattern-sanitizers"))
    assert tune.accepted and tune.validation is not None
    assert tune.validation.fps_removed and not tune.validation.tps_lost
    assert tune.validation.upstream_tests is not None and tune.validation.upstream_tests.passed
    rules = Ruleset.load(workspace.rules_dir)
    override = rules.entries["javascript.xss.taint-res-send"]
    assert override.origin == "override" and "pattern-sanitizers" in override.rule
    assert result.evaluations[-1].metrics.false_positives == 0
    assert not workspace.sanitizers_path.exists()  # OpenGrep sanitizers become rules, not Snyk proposals


async def test_sanitizer_check_is_report_only_and_export(
    workspace: HarnessConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from ouroborosast.cli import app
    from ouroborosast.html_report import render_html
    from ouroborosast.loop import LoopResult
    from ouroborosast.models import SanitizerOutput

    base = workspace.rules_dir / "baseline" / "javascript" / "xss"
    for f in base.iterdir():
        f.unlink()
    (base / "taint-res-send.yaml").write_text(
        "rules:\n- id: taint-res-send\n  mode: taint\n  languages: [javascript]\n  severity: WARNING\n"
        "  message: request data reaches res.send\n  metadata: {cwe: ['CWE-79: XSS'], category: security}\n"
        "  pattern-sources: [{pattern: $REQ.query}]\n  pattern-sinks: [{pattern: $RES.send(...)}]\n"
    )
    (base / "taint-res-send.js").write_text(
        "function h(req, res) {\n  // ruleid: taint-res-send\n  res.send(req.query.q);\n}\n"
    )
    san = SanitizerOutput(
        feasible=True, reasoning="encodes", function_name="escapeHtml", fully_qualified_name="app.escapeHtml",
        defined_in="app.js", clears=[0],
    )  # fmt: skip
    h = _harness(workspace, FakeLLM(workspace.target, sanitizer=san))
    h.write_sanitizers = False
    rec = await h.sanitizer_check()

    assert rec["opengrep_sanitised_fps"] == 1
    [c] = rec["candidates"]
    assert c["accepted"] and c["scanner"] == "opengrep"
    assert not list((workspace.rules_dir / "overrides").glob("*.yaml"))  # check mode wrote nothing
    assert "scan" not in h.llm.calls  # type: ignore[attr-defined]  # no independent review

    # Default (automated flow): the same check writes the accepted OpenGrep sanitizer as an override.
    h2 = _harness(workspace, FakeLLM(workspace.target, sanitizer=san))
    rec2 = await h2.sanitizer_check()
    assert rec2["mode"] == "write"
    written = Ruleset.load(workspace.rules_dir).entries["javascript.xss.taint-res-send"]
    assert written.origin == "override" and "pattern-sanitizers" in written.rule
    for f in (workspace.rules_dir / "overrides").glob("*"):
        if f.name != ".gitkeep":
            f.unlink()  # reset for the report/export assertions below

    result = LoopResult(evaluations=[], proposals=[], candidates=[], stop_reason="sanitizer-check only", usage={})
    result.sanitizer_checks.append(rec)
    page = render_html(workspace, result)
    assert "<h2>Sanitizer check</h2>" in page and "app.escapeHtml" in page

    # export copies HTML + SARIF into the target repo, in a folder scans exclude.
    workspace.out_dir.mkdir(parents=True, exist_ok=True)
    (workspace.out_dir / "report.html").write_text(page)
    (workspace.out_dir / "triaged.sarif").write_text("{}")
    monkeypatch.setenv("OUROBOROSAST_TARGET", str(workspace.target))
    monkeypatch.setenv("OUROBOROSAST_WORK_DIR", str(workspace.work_dir))
    assert CliRunner().invoke(app, ["export"]).exit_code == 0
    dest = workspace.target / "ouroborosast-results"
    assert {"report.html", "triaged.sarif", "README.md"} <= {p.name for p in dest.iterdir()}
    assert "ouroborosast-results" in HarnessConfig().exclude


async def test_snyk_sca_is_reported_not_triaged(workspace: HarnessConfig, tmp_path: Path) -> None:
    from ouroborosast.html_report import render_html

    from .conftest import sca_sarif, stub_snyk_test

    workspace.scanners = ["opengrep", "snyk-sca"]
    workspace.snyk_bin = stub_snyk_test(tmp_path, sca_sarif())
    workspace.max_iterations = 0
    llm = FakeLLM(workspace.target)
    result = await _harness(workspace, llm).run()

    assert result.sca is not None and result.sca.sarif is not None
    assert result.sca.sarif.name == "snyk-sca-results.sarif"
    assert result.sca.sarif.parent == workspace.out_dir.resolve()  # exported with the other SARIF
    assert result.sca.counts() == {"critical": 1, "high": 1, "medium": 1, "low": 0}
    assert [i.fix for i in result.sca.issues].count("") == 1
    assert set(llm.calls) <= {"triage", "scan", "verify"}  # no LLM task for dependency results
    page = render_html(workspace, result)
    assert "Snyk Open Source (SCA)" in page and "lodash@4.17.4" in page


def test_gate_with_snyk_sca(workspace: HarnessConfig, tmp_path: Path) -> None:
    from datetime import date, timedelta

    from ouroborosast.gate import run_gate
    from ouroborosast.policy import PolicyEngine
    from ouroborosast.snyk import load_sca
    from ouroborosast.suppressions import Ledger, Suppression, entry_id

    from .conftest import sca_sarif, stub_snyk_test

    policy = PolicyEngine(workspace.policy_dir, workspace.opa_bin)
    workspace.scanners = ["opengrep", "snyk-sca"]
    workspace.snyk_bin = stub_snyk_test(tmp_path, sca_sarif())
    res = run_gate(workspace, policy)
    assert not res.passed and "1 unsuppressed critical dependency issue(s), limit 0" in res.reasons
    assert any(p.name == "snyk-sca-gated.sarif" for p in res.sarif)

    # Accept the lodash risk through the ledger: the gate passes, high/medium stay report-only.
    [_, findings] = load_sca(workspace.out_dir / "gate" / "snyk-sca-results.sarif", [])
    crit = next(f for f in findings if "LODASH" in f.rule_id)
    ledger = Ledger(workspace.suppressions_path)
    ledger.entries[crit.fingerprint] = Suppression(
        id=entry_id(crit.fingerprint), rule_id=crit.rule_id, fingerprint=crit.fingerprint, path=crit.path, line=1,
        status="active", justification="not reachable; upgrade scheduled", approved_by="reviewer", confidence=1.0,
        created_at=date.today().isoformat(), expires_at=(date.today() + timedelta(days=30)).isoformat(),
    )  # fmt: skip
    ledger.save()
    res = run_gate(workspace, policy)
    assert res.passed and res.sca_suppressed == 1 and res.sca_counts["high"] == 1

    # Fail closed when SCA was requested but failed; no manifest only warns.
    workspace.snyk_bin = stub_snyk_test(tmp_path, None, rc=2)
    assert not run_gate(workspace, policy).passed
    workspace.snyk_bin = stub_snyk_test(tmp_path, None, rc=3)
    res = run_gate(workspace, policy)
    assert res.passed and any("no supported manifest" in w for w in res.warnings)


def test_failed_sca_never_reuses_stale_sarif(workspace: HarnessConfig, tmp_path: Path) -> None:
    from ouroborosast.snyk import SCA_SARIF_NAME, SnykSCA

    from .conftest import stub_snyk_test

    workspace.out_dir.mkdir(parents=True, exist_ok=True)
    stale = workspace.out_dir / SCA_SARIF_NAME
    stale.write_text('{"runs": []}')  # left over from an earlier, different scan
    sarif, err = SnykSCA(stub_snyk_test(tmp_path, None, rc=2)).scan(workspace.target, workspace.out_dir)
    assert sarif is None and err and not stale.exists()


def test_gate_snyk_code_failure_fails_closed(workspace: HarnessConfig, tmp_path: Path) -> None:
    from ouroborosast.gate import run_gate
    from ouroborosast.policy import PolicyEngine

    stub = tmp_path / "snyk"
    stub.write_text("#!/bin/sh\necho 'ERROR Authentication error (SNYK-0005)' >&2\nexit 2\n")
    stub.chmod(0o755)
    workspace.scanners = ["opengrep", "snyk-code"]
    workspace.snyk_bin = str(stub)
    res = run_gate(workspace, PolicyEngine(workspace.policy_dir, workspace.opa_bin))
    assert not res.passed
    assert any(r.startswith("Snyk Code was requested but did not run") and "SNYK-0005" in r for r in res.reasons)
    assert [p.name for p in res.sarif] == ["opengrep-gated.sarif"]  # OpenGrep results still published


async def test_unparseable_proposal_gets_one_yaml_repair(workspace: HarnessConfig) -> None:
    good = _good_tune()
    broken = good.model_copy(update={"rule_yaml": good.rule_yaml + "\n    bogus: { unclosed: [\n"})
    llm = FakeLLM(workspace.target, tune=broken, author=_good_author(), repair=good.rule_yaml)
    result = await _harness(workspace, llm).run()
    assert "repair" in llm.calls
    tunes = [p for p in result.proposals if p.kind == "tune"]
    assert tunes and tunes[0].accepted


async def test_closed_targets_are_remembered_across_runs(workspace: HarnessConfig) -> None:
    workspace.max_iterations = 1
    await _harness(workspace, FakeLLM(workspace.target)).run()  # nothing tunable, nothing feasible
    closed = yaml.safe_load(workspace.closed_targets_path.read_text())["closed"]
    assert {c["target"].split(":")[0] for c in closed} == {"tune", "author"}

    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    await _harness(workspace, llm).run()
    assert "tune" not in llm.calls and "author" not in llm.calls  # same evidence: skipped

    workspace.remember_closed_targets = False
    llm = FakeLLM(workspace.target, tune=_good_tune(), author=_good_author())
    await _harness(workspace, llm).run()
    assert "tune" in llm.calls


async def test_snyk_code_fps_become_snyk_ignore_proposals(workspace: HarnessConfig, tmp_path: Path) -> None:
    from .conftest import snyk_sarif, stub_snyk

    sarif = snyk_sarif([("javascript/XSS", 11, [10, 11]), ("javascript/XSS", 15, [14, 15])])
    for i, res in enumerate(sarif["runs"][0]["results"]):
        res["fingerprints"] = {"snyk/asset/finding/v1": f"finding-{i}"}
    workspace.scanners = ["opengrep", "snyk-code"]
    workspace.snyk_bin = stub_snyk(tmp_path, sarif)
    workspace.max_iterations = 1
    result = await _harness(workspace, FakeLLM(workspace.target)).run()

    [o] = [o for o in result.suppression_outcomes if o.rule_id == "snyk:javascript/XSS"]
    assert o.outcome == "snyk_ignore" and o.entry_id == "finding-0"
    [ign] = yaml.safe_load(workspace.snyk_ignores_path.read_text())["ignores"]
    assert (ign["finding_id"], ign["path"], ign["line"]) == ("finding-0", "app.js", 11)
    ledger = yaml.safe_load(workspace.suppressions_path.read_text()) if workspace.suppressions_path.exists() else {}
    assert not any(e["rule_id"].startswith("snyk:") for e in (ledger or {}).get("suppressions") or [])


async def test_a_line_matched_twice_is_judged_once(workspace: HarnessConfig) -> None:
    """Two verdicts for one key made OPA refuse the whole batch, which ended the run."""
    harness = _harness(workspace, FakeLLM(workspace.target))
    f = Finding(rule_id="r", path="app.js", start_line=1, end_line=1, message="m", snippet="exec(x)", severity="ERROR")
    records = await harness._triage_with_ledger([f, f.model_copy()], {"r": ""}, 0, "OpenGrep")
    assert [r.finding_key for r in records] == [f.key]

    both = [{"key": "k", "verdict": v, "confidence": 0.9} for v in ("true_positive", "uncertain")]
    with pytest.raises(PolicyError, match="object keys must be unique"):
        harness.policy.classifications(both)
