# METADATA
# title: New-rule acceptance
# description: |
#   Guards rules the harness authors to close false negatives. A new rule must prove
#   it detects the issue it was written for (on the real target, not just its own
#   test file), must not add noise, and must carry the metadata a downstream SARIF
#   consumer needs.
package ouroborosast.new_rule

import data.ouroborosast.common.thresholds

default decision := {"allow": false, "reasons": ["policy: no decision"]}

decision := {"allow": count(deny) == 0, "reasons": sort([r | some r in deny])}

v := input.validation

f := input.facts

severity_rank := {"INFO": 0, "WARNING": 1, "ERROR": 2}

deny contains "author judged the issue not expressible as a rule" if not input.feasible

deny contains "rule failed schema checks" if not v.schema_valid

deny contains "the engine rejected the rule (opengrep validate, or a CodeQL compile error)" if not v.opengrep_valid

deny contains "rule tests missing or failing" if not v.proposal_tests.passed

deny contains "rule does not fire on the false negative it targets" if not v.targeted_hit

deny contains sprintf("rule adds %d false positive(s) on target", [v.new_findings_fp]) if {
	v.new_findings_fp > thresholds.new_rule_max_extra_fp
}

deny contains "rule id must be namespaced (ouroborosast.* for OpenGrep, ouroborosast/* for CodeQL)" if not f.namespaced

deny contains "rule metadata must include a CWE" if not f.has_cwe

deny contains "rule must have a message" if not f.has_message

deny contains "autofix not permitted in generated rules" if f.has_autofix

deny contains "generated rules may not set paths" if f.has_paths

deny contains sprintf("severity %v below minimum", [f.severity]) if {
	object.get(severity_rank, f.severity, -1) < thresholds.new_rule_min_severity_rank
}

deny contains sprintf("language %v not allowed", [l]) if {
	some l in f.languages
	not l in thresholds.allowed_new_rule_languages
}

deny contains "rule id collides with an existing rule" if f.id in input.existing_ids

deny contains "judge did not approve" if input.judge.decision != "approve"

deny contains "judge assessed security posture as degraded" if input.judge.posture_impact == "degrades"

deny contains "judge assessed overfitting risk as high" if input.judge.overfitting_risk == "high"
