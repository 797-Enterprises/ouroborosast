# METADATA
# title: Triage classification
# description: |
#   Turns an LLM verdict into the harness's working classification. Fail-safe: a
#   finding only counts as a false positive when the model says so with high
#   confidence AND gives a concrete reason it is safe (sanitisation found, or attack
#   not feasible) backed by at least moderate evidence. Anything else stays visible
#   ("review"), and a missing verdict (refusal, error) is a true positive.
package ouroborosast.triage

import data.ouroborosast.common.thresholds

# Single form: input is {verdict, confidence, sanitization_found, attack_feasible, evidence_level}.
classification := classify(input)

# Batch form: input.records is a list of the same objects plus `key`.
classifications[r.key] := c if {
	some r in input.records
	c := classify(r)
}

evidence_rank := {"insufficient": 0, "limited": 1, "moderate": 2, "strong": 3}

evidence_ok(r) if {
	evidence_rank[object.get(r, "evidence_level", "insufficient")] >= evidence_rank[thresholds.fp_min_evidence]
}

safe_reason(r) if object.get(r, "sanitization_found", "unsure") == "yes"

safe_reason(r) if object.get(r, "attack_feasible", "unsure") == "no"

classify(r) := "fp" if {
	r.verdict == "false_positive"
	r.confidence >= thresholds.fp_min_confidence
	evidence_ok(r)
	safe_reason(r)
} else := "review" if {
	r.verdict in {"false_positive", "uncertain"}
} else := "review" if {
	r.verdict == "true_positive"
	r.confidence < thresholds.tp_min_confidence
} else := "review" if {
	# Contradiction: "real issue" but the model also says the attack is not feasible.
	r.verdict == "true_positive"
	object.get(r, "attack_feasible", "unsure") == "no"
} else := "tp"

# Why an FP claim did not count, for reports.
fp_blockers(r) := {m |
	some m in [
		"confidence below the false-positive floor",
		"evidence level below the false-positive floor",
		"no concrete safety reason (sanitisation or infeasible attack)",
	]
	_blocked(r, m)
}

_blocked(r, "confidence below the false-positive floor") if r.confidence < thresholds.fp_min_confidence

_blocked(r, "evidence level below the false-positive floor") if not evidence_ok(r)

_blocked(r, "no concrete safety reason (sanitisation or infeasible attack)") if not safe_reason(r)

# Batch form of candidate_eligible: input.records is a list of {key, confidence}.
eligible contains r.key if {
	some r in input.records
	r.confidence >= thresholds.candidate_min_confidence
}

# Whether an LLM-scanner candidate is worth verifying at all.
candidate_eligible if input.confidence >= thresholds.candidate_min_confidence
