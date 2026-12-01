# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/797-Enterprises/ouroborosast/security/advisories/new)
rather than a public issue.

## Scope notes

- OuroborosAST sends repository code to the configured model (the Anthropic API, or a
  local Claude Code login) and, when the Snyk scanners are enabled, to Snyk. Run it only on
  code you are allowed to send to those services.
- Scanned code is treated as untrusted data in every prompt. Model output never takes
  effect on its own: every rule change, suppression and sanitizer passes deterministic
  validation, an independent judge, and OPA policy. Snyk Rule Extensions are never
  created automatically.
- The `tune` workflow holds the API keys and write tokens and never runs on
  `pull_request`. Use `mode: gate` for pull requests; it makes no model calls.
