"""Harness configuration.

Precedence (highest first): CLI flags > ``OUROBOROSAST_*`` environment variables >
``ouroborosast.toml`` in the working directory > defaults below.

Acceptance thresholds (what counts as an "acceptable" false-positive / false-negative
rate) are *policy*, not configuration: they live in ``policy/data.json`` and are
evaluated by OPA. ``fp_rate_max`` / ``fn_rate_max`` here are optional overrides that
are handed to OPA as a separate data document so the decision stays in Rego.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

Effort = Literal["low", "medium", "high", "xhigh", "max"]

Scanner = Literal["opengrep", "codeql", "snyk-code", "snyk-sca"]


def _default_scanners() -> list[Scanner]:
    return ["opengrep"]


DEFAULT_MODEL = "claude-sonnet-5-5"
DEFAULT_JUDGE_MODEL = "claude-opus-5-5"


class BaselineRules(BaseModel):
    """Where the upstream OpenGrep ruleset comes from. Pinned to a commit for reproducibility."""

    repo: str = "https://github.com/opengrep/opengrep-rules.git"
    ref: str = "f1d2b562b414783763fd02a6ed2736eaed622efa"
    paths: list[str] = Field(default_factory=lambda: ["javascript"])


class HarnessConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="OUROBOROSAST_",
        env_nested_delimiter="__",
        toml_file="ouroborosast.toml",
        extra="ignore",
    )

    # --- LLM -------------------------------------------------------------------------
    backend: Literal["api", "claude-code"] = Field(
        "api", description="api: Anthropic SDK (API key). claude-code: local `claude -p` (Claude Code login)."
    )
    claude_bin: str = "claude"
    claude_timeout_s: int = 900
    model: str = Field(DEFAULT_MODEL, description="Model for triage, scanning, tuning, authoring.")
    judge_model: str = Field(
        DEFAULT_JUDGE_MODEL,
        description="Model for the independent rule judge. Deliberately a different model by default.",
    )
    effort: Effort = "high"
    judge_effort: Effort = "high"
    max_tokens: int = 16_000
    concurrency: int = Field(4, ge=1, le=32)
    max_cost_usd: float = Field(25.0, description="Hard stop for estimated API spend per run.")
    server_side_fallback: bool = Field(
        True, description="Opt into server-side refusal fallbacks (security content can trip classifiers)."
    )

    # --- Loop ------------------------------------------------------------------------
    max_iterations: int = Field(3, ge=0, le=20)
    max_attempts_per_target: int = Field(
        4,
        ge=1,
        description="Tuning/authoring retries per rule or FN within a run. Each retry carries the earlier "
        "rejection reasons; later iterations only matter while targets have attempts left.",
    )
    run_scoped_cache_tasks: list[str] = Field(
        default_factory=lambda: ["tune", "author", "sanitizer"],
        description="LLM tasks cached within a run only, so a rerun gets fresh proposals instead of "
        "replaying rejected ones.",
    )
    max_new_rules_per_iteration: int = Field(5, ge=0)
    remember_closed_targets: bool = Field(
        True, description="Skip tuning/authoring targets an earlier run closed, while their evidence is unchanged."
    )
    closed_target_ttl_days: int = Field(60, ge=1, description="How long a closed target stays closed.")
    max_tunes_per_iteration: int = Field(10, ge=0)
    propose_suppressions: bool = Field(
        True, description="At the end of a run, offer remaining FPs to the suppression ledger (policy decides)."
    )
    suppressions_file: Path | None = Field(None, description="Ledger path; defaults to <rules_dir>/suppressions.yaml.")
    snyk_fps_to_ignores: bool = Field(
        True,
        description="Propose Snyk Code false positives as Snyk ignores (rules/snyk-ignores.yaml) instead of ledger "
        "entries, so the decision lives in Snyk and applies in the UI, IDE and PR checks too.",
    )
    fp_rate_max: float | None = Field(None, ge=0, le=1, description="Override policy threshold.")
    fn_rate_max: float | None = Field(None, ge=0, le=1, description="Override policy threshold.")

    # --- Scanners --------------------------------------------------------------------
    scanners: list[Scanner] = Field(
        default_factory=_default_scanners,
        description="opengrep is always tuned; codeql is tuned the same way, with its own rates, query overrides and "
        "new queries; snyk-code adds Snyk Code findings, coverage and sanitizer proposals; "
        "snyk-sca adds Snyk Open Source dependency results (reported and gated, not triaged).",
    )
    codeql_license: Literal["", "open-source", "ghas"] = Field(
        "",
        description="Required for the codeql scanner. GitHub's terms allow free use only on open-source code (in CI "
        "only when hosted on GitHub.com): 'open-source' states that is true of the target, 'ghas' that you hold a "
        "GitHub Advanced Security licence.",
    )
    codeql_bin: str = "codeql"
    codeql_language: Literal["javascript", "java", "python"] = Field(
        "javascript", description="Language to analyse, one per profile. javascript includes TypeScript."
    )
    codeql_suite: str = Field("security-extended", description="Baseline query suite, e.g. code-scanning.")
    codeql_tests_ref: str = Field(
        "63cac45196d6e6be667dc685c7cf59e6bbf0f730",
        description="github/codeql commit whose query tests guard tuning. Keep it at the tag of the installed CLI "
        "(this is codeql-cli/v2.27.7).",
    )
    codeql_db: Path | None = Field(
        None, description="Use this CodeQL database instead of building one, e.g. from github/codeql-action."
    )
    codeql_sarif: Path | None = Field(
        None,
        description="Results that go with it, instead of analysing: for `run` the baseline suite's, for `gate` "
        "those of the configuration `codeql-config` writes, tuned queries included.",
    )
    codeql_timeout_s: int = 3600
    codeql_threads: int = Field(0, description="Evaluator threads; 0 uses every core.")
    codeql_ram_mb: int | None = None
    independent_scanner: Literal["llm", "rift"] = Field(
        "llm",
        description="Independent review that defines the FN baseline: a raw LLM review, or Snyk RIFT.",
    )
    rift_results: Path | None = Field(
        None, description="Existing RIFT output (SARIF or RIFT JSON). If unset, the harness runs `snyk rift test`."
    )
    rift_focus: str | None = Field(None, description="RIFT --focus (analysis focus name).")
    rift_verify: Literal["classify", "adjudicate"] = Field(
        "classify",
        description="classify: keep RIFT's verdict (it adjudicates on its backend), LLM assigns the CWE at low "
        "effort. adjudicate: a full independent LLM verification of every RIFT finding.",
    )
    rift_timeout_s: int = 3600
    snyk_bin: str = "snyk"
    snyk_sca_env: dict[str, str] = Field(
        default_factory=dict,
        description="Extra environment for `snyk test`, e.g. {JAVA_HOME = '...'} when the build needs an older JDK.",
    )
    snyk_sca_args: list[str] = Field(
        default_factory=list,
        description="Extra `snyk test` flags, e.g. ['--all-projects'] for monorepos or ['--dev'].",
    )
    snyk_org: str | None = None
    max_sanitizer_proposals: int = Field(5, ge=0)

    # --- Paths -----------------------------------------------------------------------
    target: Path = Path()
    rules_dir: Path = Path("rules")
    policy_dir: Path = Path("policy")
    work_dir: Path = Path(".ouroborosast")
    llm_cache_dir: Path | None = Field(
        None,
        description="LLM response cache location (default <work_dir>/cache/llm). CI sets a path that does not "
        "change with the action version, so a pin bump keeps the cache.",
    )
    baseline: BaselineRules = Field(default_factory=BaselineRules)
    export_dir_name: str = Field(
        "ouroborosast-results",
        description="Folder created in the target repo by `export` (always excluded from scans).",
    )
    fetch_baseline: bool = Field(
        True, description="Fetch/refresh the pinned baseline before scanning. Off: use rules/baseline as-is."
    )
    rule_categories: list[str] = Field(
        default_factory=lambda: ["security"],
        description="Baseline rule categories to load (metadata.category). Empty list loads everything.",
    )

    logic_flaw_cwes: list[str] = Field(
        default_factory=lambda: [
            "CWE-284", "CWE-285", "CWE-306", "CWE-425", "CWE-566", "CWE-602", "CWE-639", "CWE-862", "CWE-863",
        ],
        description="Authorization/logic weaknesses no pattern rule can express. Confirmed misses with these CWEs "
        "are reported as logic flaws, not false negatives, and never become rule-authoring targets.",
    )  # fmt: skip

    @property
    def logic_cwe_ids(self) -> frozenset[int]:
        return frozenset(int(c.upper().removeprefix("CWE-")) for c in self.logic_flaw_cwes)

    # --- Scope -----------------------------------------------------------------------
    rule_path_excludes: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Rule (qualified or bare id) -> OpenGrep path patterns it skips, e.g. seed data or "
        "startup code a rule misreads. Applied when the ruleset is written, so it survives "
        "regenerated overrides and is never something the tuner proposes.",
    )
    exclude: list[str] = Field(
        # The export folder is always excluded so the harness never scans (or uploads) its own reports.
        default_factory=lambda: ["node_modules", ".git", "dist", "build", "vendor", "*.min.js", "ouroborosast-results"]
    )
    llm_scan_extensions: list[str] = Field(
        default_factory=lambda: [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".ejs", ".hbs", ".html"]
    )
    llm_scan_max_file_bytes: int = 120_000
    context_lines: int = Field(40, description="Lines of context either side of a finding for triage.")
    match_line_tolerance: int = Field(3, description="Line slack when matching LLM to OpenGrep findings.")

    # --- Binaries --------------------------------------------------------------------
    opengrep_bin: str = "opengrep"
    opa_bin: str = "opa"
    opengrep_timeout_s: int = 600

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # OUROBOROSAST_CONFIG selects a target profile (e.g. targets/altoroj.toml); the
        # profile replaces ouroborosast.toml rather than layering on top of it.
        toml_file = os.environ.get("OUROBOROSAST_CONFIG", "ouroborosast.toml")
        return (init_settings, env_settings, TomlConfigSettingsSource(settings_cls, toml_file=toml_file))

    # Derived locations ---------------------------------------------------------------
    @property
    def baseline_dir(self) -> Path:
        return self.rules_dir / "baseline"

    @property
    def overrides_dir(self) -> Path:
        return self.rules_dir / "overrides"

    @property
    def custom_dir(self) -> Path:
        return self.rules_dir / "custom"

    @property
    def codeql_rules_dir(self) -> Path:
        return self.rules_dir / "codeql"

    @property
    def codeql_tests_dir(self) -> Path:
        return self.work_dir / "codeql" / "upstream-tests"

    @property
    def suppressions_path(self) -> Path:
        return self.suppressions_file or self.rules_dir / "suppressions.yaml"

    @property
    def snyk_ignores_path(self) -> Path:
        return self.rules_dir / "snyk-ignores.yaml"

    @property
    def closed_targets_path(self) -> Path:
        return self.rules_dir / "closed-targets.yaml"

    @property
    def sanitizers_path(self) -> Path:
        return self.rules_dir / "snyk-sanitizers.yaml"

    @property
    def cache_dir(self) -> Path:
        return self.work_dir / "cache"

    @property
    def llm_cache(self) -> Path:
        """Content-addressed LLM response cache. ``llm_cache_dir`` moves it out of ``work_dir``."""
        return self.llm_cache_dir or self.cache_dir / "llm"

    @property
    def out_dir(self) -> Path:
        return self.work_dir / "out"
