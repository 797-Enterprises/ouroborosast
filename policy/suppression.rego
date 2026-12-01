# METADATA
# title: Suppression ledger admission
# description: |
#   Decides what happens to a false positive that survived tuning. Outcomes, in
#   priority order:
#     deny         not a confident false positive; it stays visible
#     defer        the rule can still be tuned; fixing the rule beats suppressing
#     rule_review  one rule produces too many FPs; a person should decide the rule's
#                  tier (audit / non-blocking) instead of suppressing each finding
#     human        written to the ledger as `proposed`; needs a named approver
#     auto         written as `active`, approved by policy, with an expiry
package ouroborosast.suppression

import data.ouroborosast.common.thresholds

decisions[r.key] := decide(r) if some r in input.records

decision := decide(input)

decide(r) := {"outcome": outcome(r), "reasons": reasons(r), "ttl_days": thresholds.suppression_ttl_days}

outcome(r) := "deny" if {
	count(deny(r)) > 0
} else := "defer" if {
	count(defer(r)) > 0
} else := "rule_review" if {
	count(rule_review(r)) > 0
} else := "human" if {
	count(human(r)) > 0
} else := "auto"

reasons(r) := sort([x | some x in deny(r)]) if {
	count(deny(r)) > 0
} else := sort([x | some x in defer(r)]) if {
	count(defer(r)) > 0
} else := sort([x | some x in rule_review(r)]) if {
	count(rule_review(r)) > 0
} else := sort([x | some x in human(r)])

deny(r) := {"not classified as a false positive" | r.classification != "fp"} | {
"triage confidence below the false-positive floor" |
	r.confidence < thresholds.fp_min_confidence
}

defer(r) := {"rule can still be tuned; fix the rule rather than suppress" | r.tune_status == "open"} | {
"a proposed Snyk Code custom sanitizer covers this finding" |
	object.get(r, "fix_pending", "") == "sanitizer"
}

rule_review(r) := {msg |
	r.rule_fp_count > thresholds.max_suppressions_per_rule
	msg := sprintf(
		"rule has %d false positives (limit %d); decide its tier instead of suppressing each one",
		[r.rule_fp_count, thresholds.max_suppressions_per_rule],
	)
}

human(r) := (({"severity ERROR requires a named approver" | r.severity == "ERROR"} | {msg |
	some c in r.cwe
	cwe_num(c) in thresholds.high_risk_cwes
	msg := sprintf("high-risk weakness %v requires a named approver", [c])
}) | {"confidence below the auto-approval floor" | r.confidence < thresholds.suppression_auto_min_confidence}) | {
"evidence below the auto-approval floor" |
	object.get(r, "evidence_level", "insufficient") != thresholds.suppression_auto_min_evidence
}

cwe_num(c) := to_number(trim_prefix(trim_space(split(upper(c), ":")[0]), "CWE-"))
