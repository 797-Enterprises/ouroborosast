# Notices

OuroborosAST
Copyright 2026 797 Enterprises

The project code is licensed under the Apache License, Version 2.0 (see `LICENSE`),
except for the upstream-derived rule overrides described below, which keep their
upstream license.

## Upstream OpenGrep rules

OuroborosAST does not vendor the upstream ruleset. `ouroborosast fetch-rules` downloads
[opengrep/opengrep-rules](https://github.com/opengrep/opengrep-rules) at a pinned commit
into `rules/baseline/`, which is git-ignored.

Files under `rules/overrides/`, `targets/*/rules/overrides/` and `benchmarks/tuned-rules/overrides/` are **modified versions of
upstream rules**: the same rule id, narrowed by the tuning loop. They remain under the
upstream terms: **LGPL-2.1, subject to the Commons Clause License Condition v1.0**
(licensor Semgrep, Inc.; see the upstream `LICENSE`). In particular, the Commons Clause
forbids selling a product or service whose value derives substantially from that software.
Each override's original is identified by its file name, which is the upstream rule's
path-qualified id.

## CodeQL queries

Files under `rules/codeql/overrides/`, `targets/*/rules/codeql/overrides/` and
`benchmarks/tuned-rules/codeql/overrides/` are **modified versions
of queries from [github/codeql](https://github.com/github/codeql)**, Copyright (c) GitHub, Inc., used
under the MIT License. Each keeps the `@id` of its original. The query tests that guard tuning are
downloaded from the same repository at run time and are not committed.

The CodeQL CLI is separate software under the GitHub CodeQL Terms and Conditions, which limit free
use to open-source code. It is downloaded only when asked for (`INSTALL_CODEQL=1`).

## Harness-authored rules

Rules under `rules/custom/`, `rules/codeql/custom/`, `targets/*/rules/custom/`,
`benchmarks/tuned-rules/custom/` and `benchmarks/tuned-rules/codeql/custom/` (ids prefixed `ouroborosast.` or `ouroborosast/`)
were authored by the harness and are not derived from upstream rules.

## Third-party tools

The pinned OpenGrep, OPA, Snyk CLI and CodeQL binaries are downloaded and checksum-verified at run
time by `scripts/install-tools.sh`. They are not redistributed here, and each keeps its own
license.
