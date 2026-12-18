<p align="center">
  <img src="docs/assets/logo.svg" width="200" alt="OuroborosAST logo: a snake swallowing its tail around a syntax tree">
</p>

# OuroborosAST

[![CI](https://github.com/797-Enterprises/ouroborosast/actions/workflows/ci.yml/badge.svg)](https://github.com/797-Enterprises/ouroborosast/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue)
![OpenGrep 2.1.0](https://img.shields.io/badge/opengrep-2.1.0-informational)
![OPA 1.23.0](https://img.shields.io/badge/OPA-1.23.0-informational)

**A SAST scanner that eats its own tail.** The scanner's output feeds a model, and the
model rewrites the scanner. Each turn of the loop should leave it with less noise and
fewer blind spots. Hence the name: the ouroboros, the snake that consumes itself to
renew itself.

OuroborosAST puts an LLM in the tuning loop of a SAST scanner without letting it lower
the scanner's security posture. It starts with [OpenGrep](https://github.com/opengrep/opengrep)
and optionally adds CodeQL, Snyk Code, Snyk Open Source and Snyk RIFT. It reads SARIF and does
five things with Claude:

1. **Triage**: labels each finding as a true positive, a false positive or uncertain,
   with structured evidence.
2. **Tune**: narrows noisy rules so they stop matching demonstrated false positives.
3. **Independent review**: finds what the scanners missed, with a raw LLM pass or Snyk RIFT.
4. **Author**: for each missed class that a pattern can express, writes a new OpenGrep rule
   with tests, and proves it fires on the real miss.
5. **Discover sanitizers**: renders them as OpenGrep `pattern-sanitizers`, or as Snyk Code
   custom-sanitizer proposals.

It repeats this for up to N iterations, or until the false-positive and false-negative rates
fall below policy thresholds. Every proposed rule change has to pass three independent gates:
deterministic validation, a separate LLM judge, and OPA/Rego policy. The LLM proposes but
never decides.

```mermaid
flowchart LR
    subgraph evaluate["evaluate"]
        S["OpenGrep scan<br/>effective ruleset"] --> T["LLM triage"] --> C{{"OPA: classify"}}
        L["LLM scan<br/>once, cached"] --> V["LLM verify"] --> C2{{"OPA: classify"}}
        C --> M["match + metrics"]
        C2 --> M
    end
    M --> D{{"OPA: loop policy"}}
    D -- "converged / max / stalled" --> R["report + triaged SARIF"]
    D -- "continue" --> FP
    D -- "continue" --> FN
    subgraph improve["improve"]
        FP["rules with FPs"] --> TU["LLM tune"]
        FN["uncovered confirmed vulns"] --> AU["LLM author"]
        TU --> VA["validate:<br/>opengrep validate, upstream tests,<br/>proposal tests, replay on target"]
        AU --> VA
        VA --> J["LLM judge<br/>separate model"]
        J --> P{{"OPA: rule_change / new_rule"}}
        P -- "allow" --> W["write rules/overrides or rules/custom"]
    end
    W --> S
```

## Why three gates

| Gate | What it catches | Where |
|---|---|---|
| Deterministic validation | Invalid YAML or rules; broken upstream regression tests; lost known TPs on replay; a new rule that never fires on its target | `validation.py` |
| Judge (default `claude-opus-5-5`) | Fake sanitisers, repo-specific overfitting, suppressions that would hide the same vulnerability class in other codebases | `agents.judge`, `prompts.JUDGE` |
| OPA policy | Structural widening: severity downgrades, removed languages, `paths:` exclusions, mode or id changes, removed CWEs, autofix. It also enforces "judge approval is necessary, never sufficient" | `policy/*.rego` |

**Tuning may only narrow a rule.** A tuned rule must keep matching every known true
positive and its upstream `ruleid:` test cases, and must remove at least one false positive
on the target. "Fix" the noise by excluding a file and the policy denies it, even if the
judge approves. `tests/test_loop.py` pins this behaviour.

The design is fail-safe throughout:
- A false positive needs ≥0.8 confidence. Anything less is `review`, which stays visible.
- A refused or failed triage call counts as a true positive.
- When deterministic checks have already failed, the judge isn't called.

## Quick start

```bash
./scripts/install-tools.sh          # pinned, sha256-verified opengrep + opa into .tools/bin
export PATH="$PWD/.tools/bin:$PATH"
uv sync
export ANTHROPIC_API_KEY=...        # or `ant auth login`
uv run ouroborosast fetch-rules      # pinned opengrep-rules commit -> rules/baseline (git-ignored)
uv run ouroborosast scan --target ../nodejs-goof          # OpenGrep only, no LLM
uv run ouroborosast run  --target ../nodejs-goof -n 3     # full loop
```

### Without an API key

| Mode | Command | What runs |
|---|---|---|
| Claude Code backend | `ouroborosast run --target ../nodejs-goof --backend claude-code` | The full loop, through the local `claude -p` using your Claude Code login (subscription OK) |
| Dry run | `ouroborosast run --target ../nodejs-goof --dry-run` | OpenGrep, OPA and the reports for real. Prompts are saved to `.ouroborosast/out/dry-run-prompts/` and the cost is estimated. No model calls |

The `claude-code` backend isolates every call. It runs in an empty temp directory, with no
tools, no MCP servers, no skills, and no user or project settings (so no CLAUDE.md). Only
the prompt reaches the model: about 1.5K tokens of overhead, instead of the ~157K that a
default `claude -p` would load. The CLI's `total_cost_usd` feeds the same spend cap. On a
subscription, read that number as quota used, not a bill. For CI, use the `api` backend.

Outputs go to `.ouroborosast/out/`:

| File | Contents |
|---|---|
| `report.html` | A self-contained page showing what happened: a timestamped timeline, the FP/FN rate chart, each accepted and rejected proposal (rule diff, validation checks, judge verdict, OPA reasons), triage per iteration, and the independent LLM review. No external assets; all repo and model content is escaped |
| `report.md` / `report.json` | Per-iteration metrics, accepted and rejected proposals with reasons, remaining false negatives, token spend |
| `triaged.sarif` | The final scan with verdicts in `properties.ouroborosast`. Ledger-approved FPs carry SARIF `suppressions` (code scanning ignores those; see `dismiss-alerts`) |
| `decisions.jsonl` | Every OPA input and result, for audit |
| `iter-N/` | Findings, triage, candidates and proposals for each iteration |

Accepted rule changes are written to `rules/overrides/` (tuned baseline rules) and
`rules/custom/` (new `ouroborosast.*` rules). Each rule ships with an annotated test file.

Targets the proposer refused (not tunable, not feasible) go to
`rules/closed-targets.yaml`, tied to a digest of their evidence. Targets whose attempts
ran out on judge or validation rejections close for that run only, since a later run often
gets a proposal through. Later runs skip them until
the evidence changes (new FPs for that rule, new misses in that class) or the entry expires
(`closed_target_ttl_days`, 60). Delete an entry, or set `remember_closed_targets = false`, to
retry. Proposals whose YAML fails to parse get one syntax-only repair call before validation.

Confirmed misses in authorization and business-logic classes (`logic_flaw_cwes`: CWE-284,
285, 306, 425, 566, 602, 639, 862, 863) are reported separately and excluded from the FN
rate and from authoring: a pattern rule can't know which user may read which record.

## Configuration

Precedence: CLI flag > `OUROBOROSAST_*` env var > profile TOML > defaults. The profile is
`ouroborosast.toml` unless `--config` names another one.

**Target profiles.** Each target gets its own profile with its own rules and run
directories, so every target's tuning can be reviewed on its own:

```bash
uv run ouroborosast --config targets/altoroj.toml run --backend claude-code
```

[`targets/altoroj.toml`](targets/altoroj.toml) scans Java/JSP with the upstream `java/`
rules, excludes the bundled Swagger UI and jQuery, keeps its rules in
`targets/altoroj/rules/`, and writes output to `.ouroborosast/altoroj/`.

| Setting | Default | Notes |
|---|---|---|
| `model` | `claude-sonnet-5-5` | Triage, scan, tune, author |
| `judge_model` | `claude-opus-5-5` | The default differs from `model` so the reviewer doesn't share the proposer's blind spots |
| `effort` / `judge_effort` | `high` | |
| `max_iterations` | `3` | N. Later iterations cost far less than the first (triage and review are cached), and stall detection stops early |
| `max_attempts_per_target` | `4` | Proposals per noisy rule or missed class within a run, each seeing the earlier rejections |
| `max_cost_usd` | `25` | Hard stop on estimated spend |
| `fp_rate_max` / `fn_rate_max` | from `policy/data.json` (0.15) | CLI overrides are passed to OPA as data, so the decision stays in Rego |
| `rule_path_excludes` | `{}` | Rule id -> OpenGrep path patterns it skips (seed data, startup code). Human config, applied to the written ruleset, never proposed by the tuner |
| `snyk_fps_to_ignores` | `true` | Snyk Code FPs the policy would suppress become Snyk ignore proposals instead of ledger entries |

Policy thresholds are in [`policy/data.json`](policy/data.json): the FP confidence floor,
candidate confidence, allowed languages for new rules, and the extra FPs a new rule may add.

LLM responses are cached on disk, keyed by model, prompt version, schema and input. Re-runs
and later iterations only pay for changed inputs. Rule, authoring and sanitizer proposals
(`run_scoped_cache_tasks`) are cached within a run only: replaying a rejected proposal in
the next run would only be rejected again. The independent scan runs once per run.
Calls opt into server-side refusal fallbacks, because security content can trip the
classifiers.

## Independent review: LLM or Snyk RIFT

The false-negative baseline comes from an independent review of the code, set by
`independent_scanner`:

| Value | What runs | Verification |
|---|---|---|
| `llm` (default) | One structured Claude call per source file | A second LLM pass verifies each finding |
| `rift` | Snyk RIFT: `snyk rift test --experimental --sarif-file-output`, or the existing results in `rift_results` | A separate LLM pass verifies each RIFT finding, with the code at **every** location it cites |

```toml
independent_scanner = "rift"
rift_results = "../juice-shop/rift.sarif"   # optional: reuse a finished RIFT run
rift_focus = "authentication"               # optional: RIFT --focus
```

- **Formats:** RIFT output is read as SARIF or as RIFT's JSON (`{"findings": [...]}`),
  detected by content rather than extension.
- **CWE and confidence:** RIFT findings carry neither. The verifier assigns the CWE, and
  findings enter verification at 0.9.
- **Coverage across locations:** RIFT findings often span several files (route,
  middleware, model). A scanner finding at any cited location counts as coverage.
  A new rule counts as firing on its target if it hits any cited location.
- **Everything downstream is unchanged:** triage, rule tuning, FN-rule authoring, the
  judge and OPA all work as they do with the LLM review.

## CodeQL

Add `codeql` to `scanners` and CodeQL goes through the same loop as OpenGrep: triage, tuning,
authoring, validation, judge, OPA, ledger and gate. Each engine is measured on its own, gets its
own proposals, and stops when its own rates converge. The run counts as converged only when both do.

```toml
scanners = ["opengrep", "codeql"]
codeql_license = "open-source"     # or "ghas"; required, see below
codeql_language = "javascript"     # includes TypeScript; or java, python
```

```bash
INSTALL_CODEQL=1 ./scripts/install-tools.sh     # pinned, sha256-verified bundle (needs zstd on Linux)
uv run ouroborosast run --target ../nodejs-goof --scanner codeql
```

**Licence.** The queries are MIT, but [GitHub's terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md)
allow free use of the CodeQL CLI only on open-source code, and in CI only when that code is hosted
on GitHub.com. Anything else needs GitHub Advanced Security. CodeQL won't run until
`codeql_license` says which applies.

| Step | OpenGrep | CodeQL |
|---|---|---|
| Baseline | pinned `opengrep-rules` commit | the `security-extended` suite in the pinned bundle (`codeql_suite`) |
| Tuned rule | `rules/overrides/<id>.yaml` | `rules/codeql/overrides/<id>.ql`, same `@id`; replaces the original's results |
| New rule | `rules/custom/`, `ouroborosast.*` | `rules/codeql/custom/`, `ouroborosast/*` |
| Accepted by the engine | `opengrep validate` | the query compiles; a failed compile gets up to two repair calls |
| Upstream regression | the rule's test file must pass | the query's own tests from `github/codeql`: the tuned query must raise exactly the alerts the original does |
| Proposal tests | `ruleid:` / `ok:` comments | the same comments; an alert on an unannotated line also fails |
| No scoping by place | `paths` is denied | predicates such as `getFile()` or `getRelativePath()` are denied |

Differences to know about:

- **Time.** CodeQL compiles each new query for a minute or more before it can run. Proposals waiting to be
  compiled go into one call, and a query that hasn't changed is read from CodeQL's compile cache. Lower
  `max_tunes_per_iteration` and `max_new_rules_per_iteration` if a CI job still runs out of time.
- **Cost.** Findings from both engines are triaged, and a vulnerability both miss gets a proposal for each.
- **Sanitizers.** There is no separate sanitizer search for CodeQL. Its tuner extends the query's
  `Sanitizer` class directly.
- **TypeScript** needs Node.js on `PATH`. Without it, a target or upstream test with `.ts` files can't
  be extracted, and the check fails closed.
- **Languages.** JavaScript is what the tests cover. Java and Python use the same path but are not
  tested here. For Java, CodeQL may run the project's Maven or Gradle to resolve dependencies.
- If CodeQL can't start, `run` stops before any model call. The gate fails closed.

In the composite action, [github/codeql-action](https://github.com/github/codeql-action) installs CodeQL,
builds the database and runs the queries, and the compile cache is kept between runs. For the gate it runs
the tuned queries in place of the originals. The tuning loop then uses the same CLI and database to try
proposals, which the action has no step for. Elsewhere, `ouroborosast codeql-config` writes the same
configuration, and `codeql_db` and `codeql_sarif` take the results.

Add `codeql` to `scanners` and set `codeql-license`. If the same job also calls
`github/codeql-action/upload-sarif`, pin it to the version `action.yml` uses (v4.39.7): that action refuses
to run two versions in one job. The SARIF is in the
`sarif-codeql` output. `ouroborosast test-rules --engine codeql` tests the saved queries.

## Benchmark

```bash
uv run ouroborosast benchmark benchmarks/node.toml
```

Scans each target with each engine twice, with stock rules and with the tuned ones, and scores both
against a fixed answer key. No model calls. The report goes to `.ouroborosast/benchmark/benchmark.md`.

- **Answer keys** (`benchmarks/truth/*.yaml`) hold for one pinned commit. Each place is `vulnerable`,
  `safe`, or `hardening`: true, but dependent on deployment, such as cookie flags and rate limits.
  Results say *Provisional* until a person signs `reviewed_by`.
- **Nothing is guessed.** A report the key doesn't cover widens the precision range and goes to a
  `*.pending.yaml` file to be labelled, without saying which engine reported it.
- **Holdouts are the headline.** Tuned rules do well on the code they were written against, so
  `tuned-on` targets are reported separately.
- **Snyk Code** can be added, but its [terms](https://snyk.io/policies/terms-of-service) forbid
  benchmarking with the service and treat performance-test results as Snyk's confidential information.
  The suite won't load with it until `snyk_permission` records who approved it. Its rules can't be
  tuned either: "tuned" there means after the ignores recorded in Snyk. `benchmarks/node-tuned-snyk.toml`
  adds it to the tuned suite as a personal, unofficial comparison
  ([results](benchmarks/results/node-tuned-snyk.md)).

**Latest results** ([full report](benchmarks/results/node-tuned.md)), on two apps the rules were not tuned
on (NodeGoat and DVNA, 33 labelled vulnerabilities). The rules came from tuning on nodejs-goof and juice-shop.
Reproduce with `benchmarks/node-tuned.toml`, or `benchmarks/node-tuned-snyk.toml` to add Snyk Code.

| Engine | Found, stock rules | Found, tuned rules | Precision, stock to tuned |
|---|---:|---:|---:|
| CodeQL | 18 | 20 | 100% to 100% |
| OpenGrep | 12 | 13 | 90% to 90% |
| Snyk Code | 16 | not tunable | 89% |

These are provisional: no person has signed the answer keys, the samples are small, one OpenGrep rule was
corrected after seeing its DVNA hits, and some labels were added after reading where Snyk Code reported.

## CI gate (no LLM)

The tuning loop is expensive and runs on a schedule. Pull requests run the **gate**
instead. It's deterministic, makes no model calls, and trusts only reviewed artefacts:

```bash
ouroborosast --config targets/juice-shop.toml gate            # exit 0 = pass, 1 = fail
ouroborosast gate --target . --scanner snyk-code              # include Snyk Code findings
```

1. Scan with the effective ruleset: baseline plus tuned overrides plus custom rules.
2. Remove findings covered by **active, unexpired** ledger entries. If the ledger can't be
   read, the gate fails closed: no suppressions are applied, which can only make it stricter.
3. Count what's left by severity. `policy/gate.rego` decides pass or fail. The default is
   `gate_max: {ERROR: 0, WARNING: -1, INFO: -1}`, where -1 means unlimited.
4. Write SARIF with ledger suppressions marked, for code-scanning upload.

In the composite action, set `mode: gate`. That mode needs no Anthropic key.

Code scanning does not act on SARIF `suppressions`, so after uploading the gate SARIF run
the action again with `mode: dismiss-alerts` (`ouroborosast dismiss-alerts --sarif ...`). It
dismisses the alerts the ledger suppresses as false positives, with the entry id in the
comment, and reopens alerts it dismissed earlier whose entry has since expired or been
removed. Alerts a person dismissed are left alone. It needs `security-events: write`.

## Triage evidence

Triage returns decomposed evidence alongside the verdict:

- `sanitization_found`: yes, no or unsure
- `attack_feasible`: yes, no or unsure
- `evidence_level`: insufficient, limited, moderate or strong

`policy/triage.rego` counts a finding as a false positive only when all three hold:

1. Confidence is at least 0.8.
2. Evidence is at least `moderate`.
3. There's a concrete safety reason: sanitisation found, or the attack is infeasible.

A "true positive" whose attack the model also calls infeasible goes to review. Auto-approved
suppressions also need `strong` evidence.

Triage prompts include the code at each **data-flow step**, not just the sink's file.
OpenGrep runs with `--dataflow-traces`, and Snyk Code supplies its own `codeFlows`.

## Reproducible decisions

Every run copies `policy/` to `<work_dir>/policy-snapshot` and evaluates only against the
copy. The run's saved settings record a digest of the policy (`policy_digest`). Editing
policy while a run is in flight can't change that run's decisions. An earlier version
read policy live, and a mid-run edit silently reclassified every false positive.

## Snyk Open Source (SCA)

Add `snyk-sca` to `scanners`. The harness runs
`snyk test --sarif-file-output=snyk-sca-results.sarif` in the target, once per run. For
repos whose manifests live in subfolders, add `snyk_sca_args = ["--all-projects"]`.

- **Reported and gated, not triaged or tuned.** A vulnerable version is a fact about the
  manifest, not a code pattern for a model to adjudicate. No LLM call touches SCA results.
- **Report:** counts by severity, taken from Snyk's own severity rather than SARIF's
  three levels. Upgrade-fix coverage, and the worst 40 issues by severity and CVSS.
- **SARIF:** `snyk-sca-results.sarif` goes to the run output and to `ouroborosast-results/`
  in the target. The tune workflow uploads it to code scanning as its own category.
- **Ledger:** accept a dependency risk through the ledger like any other finding. Entries
  are keyed on advisory plus `package@version`, so they lapse when the version changes.
- **Gate:** `gate_max_sca` in `policy/data.json` sets the limits. The default blocks on
  any unsuppressed **critical**; high, medium and low are reported only. The gate fails
  closed if SCA was requested but couldn't run. A repo with no supported manifest only
  warns.
- **CI:** `scripts/install-tools.sh` installs a pinned, checksum-verified Snyk CLI
  (1.1308.4) when `INSTALL_SNYK=1`. The action sets that automatically when `scanners`
  includes a Snyk scanner. Add a `SNYK_TOKEN` secret.

```bash
ouroborosast --config targets/juice-shop.toml sca     # SCA only, attached to the last run's report
ouroborosast gate --scanner snyk-sca                   # PR gate including dependencies
```

## Suppression ledger

Some false positives can't be removed by a rule: no narrowing separates them from true
positives without overfitting. Those go to a ledger, `<rules_dir>/suppressions.yaml`,
which is reviewed in the same PR as rule changes.

- **Keyed by fingerprint:** rule + path + matched code (whitespace-insensitive) +
  occurrence. An entry survives the code moving. It goes **stale** when the matched
  code changes, and the finding is then triaged again.
- **Evidence and expiry:** each entry records the triage verdict, confidence, rationale,
  who approved it and an expiry date (default 90 days).
- **Applied before triage:** approved entries skip the LLM. That saves cost and stops
  verdicts drifting between iterations. The finding is still reported, with a SARIF
  `suppressions` entry; `dismiss-alerts` mirrors it into code scanning.
  An LLM false-positive verdict alone only annotates the SARIF; it never suppresses.
- **`policy/suppression.rego` decides each candidate** at the end of a run:

| Outcome | When |
|---|---|
| `deny` | Not a confident false positive (below the 0.8 floor) |
| `defer` | The rule can still be tuned, or a proposed Snyk sanitizer covers it. Fixing the cause beats suppressing |
| `rule_review` | One rule has more than 5 FPs. A person should decide its tier (audit / non-blocking) instead of suppressing each one |
| `human` | Written as `proposed`. Needs a named approver: severity ERROR, a high-risk CWE (injection, XSS, path traversal, SSRF, authz...), or confidence below 0.9 |
| `auto` | Written as `active`, approved by `policy:auto`, with an expiry |

```bash
ouroborosast suppressions list                       # every entry: applied / proposed / expired / stale
ouroborosast suppressions approve sup-1234 --by "S. Schmidt"
ouroborosast suppressions approve --all-proposed --by "S. Schmidt"
ouroborosast suppressions prune --stale              # drop expired and no-longer-matching entries
ouroborosast suppressions propose                    # re-run the policy over the last saved run
```

## Snyk Code

Add `snyk-code` to `scanners`, in a profile or with `--scanner snyk-code`. The harness
runs `snyk code test --sarif-file-output` once per run (Snyk rules don't change between
iterations), using the Snyk CLI's current login and org (`snyk_org` overrides it).

- **Triage** works as it does for OpenGrep. Ignores already recorded in Snyk are respected
  and counted, not triaged. Snyk's taint flows are passed to triage.
- **False positives become Snyk ignore proposals,** not ledger entries, in
  `<rules_dir>/snyk-ignores.yaml`, keyed by Snyk's finding id. An ignore created in Snyk
  applies in the UI, IDE and PR checks too; a ledger entry only applies in this gate. Each
  proposal carries the triage rationale. Create it in Snyk (`snyk ignore create`, or
  `POST /rest/orgs/{org}/policies` with an `ignore` action matching
  `snyk/asset/finding/v1`); the next run drops proposals Snyk reports as ignored.
- **Coverage:** confirmed vulnerabilities are counted by who reports them: both scanners,
  OpenGrep only, Snyk Code only, or neither. Snyk Code takes no custom rules, so its
  misses become authoring targets for OpenGrep custom rules.
- **Custom sanitizers:** see *Sanitizer candidates* below. Candidates come from Snyk false
  positives and from findings **already ignored in Snyk**, whose justifications are the
  evidence. One sanitizer can replace a whole cluster of per-finding ignores. Each
  proposal passes three gates:
  1. Deterministic checks: the function is defined where claimed, the FQN ends with
     its name, it appears on every flow it claims to clear, the rule keys are no
     broader than the findings, and it is first-party code.
  2. A sanitizer-specific judge.
  3. `policy/snyk_sanitizer.rego`.

  Accepted proposals go to `<rules_dir>/snyk-sanitizers.yaml`. They are **never applied
  automatically**: Rule Extensions are Group-wide, Enterprise-only, immutable once
  published, and take up to nine hours to apply. Create each as a draft in Snyk, run an
  impact test, then publish and assign.

## Sanitizer candidates (OpenGrep and Snyk Code)

One search, two outputs.

**Where candidates come from:**
- Snyk Code false positives.
- Snyk Code findings already ignored in Snyk, with their recorded justifications.
- OpenGrep false positives on **taint-mode** rules where triage reported
  `sanitization_found: yes`.

**How each is decided:** a shared agent proposes the first-party function (name, file,
FQN, type). Deterministic checks run first, then a sanitizer judge, then
`policy/snyk_sanitizer.rego`.

| Scanner | What an accepted candidate becomes |
|---|---|
| Snyk Code | A Rule Extension proposal in `snyk-sanitizers.yaml`. A person creates it in Snyk. |
| OpenGrep | `pattern-sanitizers: [name(...), $OBJ.name(...)]` added to the taint rule. It goes through the normal tune gates (upstream tests, no lost TPs, OPA) before it's written as an override. |

## RIFT verification modes

`rift_verify = "classify"` is the default. RIFT adjudicates on its own backend, so its
verdict stands, and a low-effort LLM call only assigns the CWE that coverage matching and
FN-rule grouping need. `rift_verify = "adjudicate"` re-verifies every finding with the
code at every location it cites.

## Rule categories

The upstream ruleset mixes `security` rules with `correctness`, `best-practice` and
`portability` ones. On TaintedPort, a single i18n rule produced 406 of 420 findings.
`rule_categories` (default `["security"]`) filters the baseline. Set it to `[]` to load
everything.

## GitHub Actions

- **`ci.yml`** runs on push and PR: ruff, mypy (strict), pytest, `opa test` with an 80%
  coverage gate, and `opengrep test` over every tuned and custom rule.
- **`tune.yml`** runs on manual dispatch and weekly. It checks out a target (default
  `snyk-labs/nodejs-goof`), runs the harness, uploads the triaged SARIF to code scanning and
  opens a PR with rule updates. The report is the PR body. It never runs on
  `pull_request`, because it holds the API key and write tokens.
- **`action.yml`** is a composite action other repos can call:

```yaml
- uses: 797-Enterprises/ouroborosast@<commit-sha>   # pin to a SHA, not a tag
  with:
    target: .
    config: .github/ouroborosast/config.toml   # your profile: excludes, baseline paths
    rules-dir: .github/ouroborosast/rules      # your rules; updates land in your checkout
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
    max-iterations: 3
```

Path outputs (`sarif`, `sarif-snyk-code`, `sarif-snyk-sca`, `report`, `rules-report`,
`rules-summary`, `out-dir`) are
absolute and are set only when the file exists, so a caller can test `!= ''` before an
upload. Exclude the rules folder from scanning in your profile: rule test files are
vulnerable on purpose. A working example is the
[nodejs-goof setup](https://github.com/snyk-schmidtty/nodejs-goof/tree/master/.github/ouroborosast).

Repository setup: add an `ANTHROPIC_API_KEY` secret, ideally on an `llm` environment with
required reviewers. Allow Actions to create PRs under Settings → Actions → General.

All actions are pinned by SHA, Dependabot keeps them and `uv.lock` current, and the
OpenGrep and OPA binaries are pinned and checksum-verified.

### Rules report

A tune run also writes `rules.html`: every custom rule, tuned override, OpenGrep sanitizer,
Snyk Rule Extension proposal and ledger entry, each marked new, changed or unchanged in
this run (from `git status` of the rules directory). Overrides are shown as a diff against
the upstream rule, every rule's OpenGrep test is run, and accepted changes carry the judge's
rationale. Its Markdown form goes to the job summary, with the run's token usage and
estimated cost by model, iteration and task. Locally:

```bash
uv run ouroborosast rules-report --run .ouroborosast/out/run.json
```

## Layout

```
src/ouroborosast/   config, sarif, opengrep, rules, llm, prompts, agents, validation, matching, policy, loop, report, cli
policy/            Rego: triage, rule_change, new_rule, loop (+ data.json thresholds, tests)
rules/baseline/    fetched upstream rules (git-ignored; LGPL-2.1 + Commons Clause, not vendored)
rules/overrides/   tuned rules, named by qualified id, e.g. javascript.express.….rule-id.yaml
rules/custom/      harness-authored rules + tests
tests/             unit + end-to-end loop tests (real opengrep/opa, fake LLM)
scripts/           install-tools.sh
```

Upstream reuses rule ids across files. For example, `template-explicit-unescape` exists
for EJS, Pug and Mustache. The harness therefore keys rules by a path-qualified id, the
same way OpenGrep builds `check_id`.

## Threat model and limits

- **Prompt injection from scanned code.** Repository content is framed as untrusted data
  in every prompt. More importantly, nothing the model says can bypass replay against
  known TPs, the upstream tests, or the Rego guardrails.
- **Ground truth is model-derived.** The FN rate is measured against LLM findings that a
  second LLM pass has verified, not against a labelled benchmark. Treat the rates as a
  tuning signal, not an accuracy claim. Add a labelled corpus before relying on the numbers.
- **Rule changes are proposals.** They land as a PR for human review and are never pushed
  to `main`.
- **Licensing.** The baseline rules are LGPL-2.1 with the Commons Clause. Tuned overrides
  are derivative works of those rules.

## Licensing

The project code is licensed under the [Apache License 2.0](LICENSE). Upstream-derived
rule overrides are not: they keep the upstream LGPL-2.1 + Commons Clause terms; see
[NOTICE.md](NOTICE.md). Report vulnerabilities as
described in [SECURITY.md](SECURITY.md).
