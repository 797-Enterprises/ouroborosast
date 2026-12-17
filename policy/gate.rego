# METADATA
# title: CI gate
# description: |
#   Deterministic pass/fail for pull-request scans. No model is involved: the gate runs
#   OpenGrep (and optionally CodeQL and Snyk Code) with the tuned and custom rules, removes findings
#   covered by active ledger entries, and counts what is left by severity. The LLM loop
#   improves the rules and the ledger on a schedule; the gate only consumes them.
package ouroborosast.gate

import data.ouroborosast.common.thresholds

default decision := {"pass": false, "reasons": ["policy: no decision"], "warnings": []}

decision := {"pass": count(deny) == 0, "reasons": sort([r | some r in deny]), "warnings": sort([w | some w in warn])}

limit(sev) := object.get(thresholds.gate_max, sev, -1)

deny contains sprintf("%d unsuppressed %s finding(s), limit %d", [n, sev, limit(sev)]) if {
	some sev, n in input.counts
	limit(sev) >= 0
	n > limit(sev)
}

# Fail-closed: an unreadable ledger means no suppressions were applied, which can only
# make the gate stricter. It is reported, not a failure in itself.
warn contains "suppression ledger could not be read; no suppressions applied (fail-closed)" if not input.ledger_ok

warn contains sprintf("%d ledger entr(y/ies) expired; their findings count again", [input.expired]) if input.expired > 0

# --- Snyk Open Source (dependency) results ------------------------------------------------

sca_limit(sev) := object.get(thresholds.gate_max_sca, sev, -1)

deny contains sprintf("%d unsuppressed %s dependency issue(s), limit %d", [n, sev, sca_limit(sev)]) if {
	input.sca != null
	input.sca.ran
	some sev, n in input.sca.counts
	sca_limit(sev) >= 0
	n > sca_limit(sev)
}

# Fail closed: SCA was requested but could not run (auth, build tool missing, network).
deny contains sprintf("Snyk Open Source was requested but did not run: %s", [input.sca.error]) if {
	input.sca != null
	not input.sca.ran
	not object.get(input.sca, "no_manifest", false)
}

# Fail closed: CodeQL was requested but could not run (no CLI, licence not stated, extraction failed).
deny contains sprintf("CodeQL was requested but did not run: %s", [input.codeql.error]) if {
	object.get(input, "codeql", null) != null
	not input.codeql.ran
}

# Fail closed: Snyk Code was requested but could not run (auth, network, org entitlement).
deny contains sprintf("Snyk Code was requested but did not run: %s", [input.snyk_code.error]) if {
	input.snyk_code != null
	not input.snyk_code.ran
}

warn contains "Snyk Open Source found no supported manifest; no dependency results" if {
	input.sca != null
	not input.sca.ran
	object.get(input.sca, "no_manifest", false)
}
