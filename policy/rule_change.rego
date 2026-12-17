# METADATA
# title: Tuned-rule acceptance
# description: |
#   Guards changes to existing (baseline or previously tuned) rules. The governing
#   principle: tuning may only *narrow* a rule to drop demonstrated false positives.
#   It may never lose a known true positive, break the rule's upstream regression
#   tests, or widen scope through structural edits (severity, language, paths, mode).
#   The LLM judge's approval is necessary but never sufficient.
package ouroborosast.rule_change

default decision := {"allow": false, "reasons": ["policy: no decision"]}

decision := {"allow": count(deny) == 0, "reasons": sort([r | some r in deny])}

v := input.validation

m := input.validation.mutation

# --- deterministic validation -------------------------------------------------------

deny contains "rule failed schema checks" if not v.schema_valid

deny contains "the engine rejected the rule (opengrep validate, or a CodeQL compile error)" if not v.opengrep_valid

deny contains "upstream regression tests no longer pass" if {
	v.upstream_tests != null
	not v.upstream_tests.passed
}

deny contains "proposal tests missing or failing" if not v.proposal_tests.passed

deny contains sprintf("lost %d known true positive(s) on target", [count(v.tps_lost)]) if {
	count(v.tps_lost) > 0
}

deny contains "change removes no false positives on target" if count(v.fps_removed) == 0

deny contains sprintf("introduced %d new finding(s) triaged as false positive", [v.new_findings_fp]) if {
	v.new_findings_fp > 0
}

# --- structural guardrails ----------------------------------------------------------

deny contains "rule id changed" if m.id_changed

deny contains "rule mode changed" if m.mode_changed

deny contains "severity downgraded" if m.severity_downgraded

deny contains sprintf("languages removed: %v", [m.languages_removed]) if count(m.languages_removed) > 0

deny contains "paths include/exclude changed (file-scoped suppression is not tuning)" if m.paths_changed

deny contains sprintf("CWE metadata removed: %v", [m.cwe_removed]) if count(m.cwe_removed) > 0

deny contains "autofix not permitted in generated rules" if m.has_autofix

deny contains "proposal is identical to current rule" if m.unchanged

# Removing a positive pattern widens nothing but can silently drop coverage; it is
# only acceptable when the upstream tests exist to prove coverage is intact.
deny contains "positive patterns removed without upstream regression tests" if {
	count(m.positive_patterns_removed) > 0
	v.upstream_tests == null
}

# --- independent judge --------------------------------------------------------------

deny contains "judge did not approve" if input.judge.decision != "approve"

deny contains "judge assessed security posture as degraded" if input.judge.posture_impact == "degrades"

deny contains "judge assessed overfitting risk as high" if input.judge.overfitting_risk == "high"

deny contains "judge assessed the change as not generalising" if not input.judge.generalizes
