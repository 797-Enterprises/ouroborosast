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

Files under `rules/overrides/` and `targets/*/rules/overrides/` are **modified versions of
upstream rules**: the same rule id, narrowed by the tuning loop. They remain under the
upstream terms: **LGPL-2.1, subject to the Commons Clause License Condition v1.0**
(licensor Semgrep, Inc.; see the upstream `LICENSE`). In particular, the Commons Clause
forbids selling a product or service whose value derives substantially from that software.
Each override's original is identified by its file name, which is the upstream rule's
path-qualified id.

Rules under `rules/custom/` and `targets/*/rules/custom/` (ids prefixed `ouroborosast.`)
were authored by the harness and are not derived from upstream rules.

## Third-party tools

The pinned OpenGrep, OPA and Snyk CLI binaries are downloaded and checksum-verified at run
time by `scripts/install-tools.sh`. They are not redistributed here, and each keeps its own
license.
