"""Benchmark scoring, its fairness rules, and a scan of one target with OpenGrep and the CodeQL stub."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

from ouroborosast import benchmark as bm
from ouroborosast.config import HarnessConfig
from ouroborosast.models import Finding

from .conftest import needs_opengrep, proposal, stub_codeql, stub_query

C = "a" * 40


def _f(line: int, cwe: str = "CWE-79", rule: str = "r1", path: str = "app.js") -> Finding:
    return Finding(rule_id=rule, path=path, start_line=line, end_line=line, cwe=[cwe] if cwe else [])


def _issue(id_: str, line: int, label: str = "vulnerable", cwe: str = "CWE-79") -> bm.Issue:
    return bm.Issue(id=id_, label=label, cwes=[cwe], path="app.js", lines=(line, line))  # type: ignore[arg-type]


def _target(role: str = "holdout", name: str = "t") -> bm.Target:
    return bm.Target(name=name, commit=C, truth=Path("t.yaml"), role=role)  # type: ignore[arg-type]


def _score(findings: list[Finding], issues: list[bm.Issue], **kw: object) -> bm.Score:
    truth = bm.Truth(target="t", commit=C, issues=issues)
    return bm.score(_target(**kw), truth, "opengrep", "untuned", findings, 3)  # type: ignore[arg-type]


def test_scoring_counts_places_not_rules() -> None:
    s = _score(
        [_f(10), _f(10, rule="r2"), _f(30), _f(50)], [_issue("V1", 10), _issue("V2", 90), _issue("S1", 30, "safe")]
    )
    assert (s.findings, s.true_sites, s.false_sites) == (4, 1, 1)
    assert s.found == ["V1"] and s.missed == ["V2"] and s.flagged_safe == ["S1"]
    assert [u.line for u in s.unlabelled] == [50]


def test_matching_needs_the_same_weakness_nearby() -> None:
    issues = [_issue("V1", 10)]
    assert _score([_f(13)], issues).found == ["V1"]
    assert _score([_f(14)], issues).found == []
    assert _score([_f(10, "CWE-89")], issues).found == []
    assert _score([_f(10, "")], issues).found == ["V1"]  # a rule without a CWE is judged on place alone


def test_nearer_label_wins_when_safe_and_vulnerable_code_are_close() -> None:
    issues = [_issue("V1", 10), _issue("S1", 12, "safe")]
    assert _score([_f(12)], issues).false_sites == 1
    assert _score([_f(10)], issues).found == ["V1"]


def test_unlabelled_places_widen_precision_instead_of_being_guessed() -> None:
    [t] = bm.totals([_score([_f(10), _f(30), _f(50), _f(70)], [_issue("V1", 10), _issue("S1", 30, "safe")])], "holdout")
    assert t.precision == (0.25, 0.75) and t.f1 is None
    [t] = bm.totals([_score([_f(10), _f(30)], [_issue("V1", 10), _issue("S1", 30, "safe")])], "holdout")
    assert t.precision == (0.5, 0.5) and t.f1 == pytest.approx(2 / 3)


def test_hardening_counts_neither_way() -> None:
    [t] = bm.totals([_score([_f(10), _f(30)], [_issue("V1", 10), _issue("H1", 30, "hardening")])], "holdout")
    assert (t.hardening, t.false_sites, t.precision) == (1, 0, (1.0, 1.0))
    assert t.strict_precision == 0.5


def test_tuned_on_targets_stay_out_of_the_headline() -> None:
    issues = [_issue("V1", 10)]
    scores = [_score([], issues), _score([_f(10)], issues, role="tuned-on", name="train")]
    assert [t.found for t in bm.totals(scores, "holdout")] == [0]
    assert [t.found for t in bm.totals(scores, "tuned-on")] == [1]


def test_wilson_interval() -> None:
    lo, hi = bm.wilson(8, 10)
    assert (round(lo, 2), round(hi, 2)) == (0.49, 0.94)
    assert bm.wilson(0, 0) == (0.0, 1.0)


def _suite(tmp_path: Path, extra: str = "", engines: str = '["opengrep", "codeql"]', commit: str = C) -> Path:
    p = tmp_path / "suite.toml"
    p.write_text(
        f'name = "s"\nengines = {engines}\nrules_dir = "rules"\n{extra}\n[[target]]\nname = "app"\n'
        f'path = "project"\ncommit = "{commit}"\nrole = "holdout"\ntruth = "app.yaml"\n'
    )
    return p


def test_snyk_needs_recorded_permission(tmp_path: Path) -> None:
    engines = '["opengrep", "snyk-code"]'
    with pytest.raises(bm.BenchmarkError, match="snyk_permission"):
        bm.Suite.load(_suite(tmp_path, engines=engines))
    assert bm.Suite.load(_suite(tmp_path, 'snyk_permission = "J. Doe, 2026-12-15"', engines)).snyk_permission


def test_labels_hold_for_one_commit(tmp_path: Path) -> None:
    suite = bm.Suite.load(_suite(tmp_path))
    (tmp_path / "app.yaml").write_text(yaml.safe_dump({"target": "app", "commit": "b" * 40, "issues": []}))
    with pytest.raises(bm.BenchmarkError, match="labels commit"):
        bm.Truth.load(suite.targets[0].truth, suite.targets[0])


@needs_opengrep
def test_untuned_and_tuned_scan(workspace: HarnessConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The fixture app has one real XSS, one escaped look-alike and one exec(); tuning fixes OpenGrep only."""
    monkeypatch.setattr(bm, "fetch_baseline", _copy_baseline)
    git = ["git", "-C", str(workspace.target), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    for kind, d, name in (("tune", "overrides", "javascript.xss.naive-res-send"), ("author", "custom", "x")):
        (tmp_path / "rules" / d).mkdir()
        (tmp_path / "rules" / d / f"{name}.yaml").write_text(proposal(kind)[0])
    suite = bm.Suite.load(_suite(tmp_path, commit=head))
    issues = [_issue("XSS", 15), _issue("ESC", 11, "safe")]
    truth = {"target": "app", "commit": head, "issues": [i.model_dump(mode="json") for i in issues]}
    (tmp_path / "app.yaml").write_text(yaml.safe_dump(truth))
    workspace.codeql_bin = stub_codeql(
        tmp_path, {"CWE-079/ReflectedXss.ql": stub_query("js/reflected-xss", r"res\.send\('<h1>")}
    )
    workspace.codeql_license = "open-source"

    report, info = bm.run(suite, workspace, tmp_path / "bench")
    cells = {(s.engine, s.variant): s for s in info["scores"]}
    before, after = cells["opengrep", "untuned"], cells["opengrep", "tuned"]
    assert (before.true_sites, before.false_sites, after.true_sites, after.false_sites) == (1, 1, 1, 0)
    assert [u.line for u in after.unlabelled] == [19]  # the new rule's exec() hit: no label, so not counted as right
    assert cells["codeql", "tuned"].note.startswith("no tuned rules")
    text = report.read_text()
    assert "**Provisional.**" in text and "no tuned rules yet" in text

    [pending] = info["pending"]
    body = pending.read_text()
    assert yaml.safe_load(body)["issues"][0]["label"] is None
    assert not any(w in body.lower() for w in ("opengrep", "codeql", "ouroborosast"))  # labelling stays blind

    truth["issues"].append(_issue("CMD", 19, cwe="CWE-78").model_dump(mode="json"))  # type: ignore[attr-defined]
    truth["reviewed_by"] = "A Person"
    (tmp_path / "app.yaml").write_text(yaml.safe_dump(truth))
    report, info = bm.run(suite, workspace, tmp_path / "bench")
    assert not info["pending"] and not pending.exists()
    assert "Provisional" not in report.read_text() and "Gained: CMD" in report.read_text()

    suite.targets[0].commit = C
    with pytest.raises(bm.BenchmarkError, match="suite pins"):
        bm.scan(suite, workspace, tmp_path / "bench")


def _copy_baseline(_spec: object, dest: Path) -> str:
    import shutil

    src = Path(__file__).parent / "fixtures" / "rules" / "baseline"
    if not dest.exists():
        shutil.copytree(src, dest)
    return ""
