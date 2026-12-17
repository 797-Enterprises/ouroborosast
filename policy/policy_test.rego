package ouroborosast_test

import data.ouroborosast.gate
import data.ouroborosast.loop
import data.ouroborosast.new_rule
import data.ouroborosast.rule_change
import data.ouroborosast.snyk_sanitizer
import data.ouroborosast.suppression
import data.ouroborosast.triage

# --- triage -------------------------------------------------------------------------

fp_ev := {"sanitization_found": "yes", "attack_feasible": "unsure", "evidence_level": "strong"}

test_confident_fp_is_fp if {
	triage.classification == "fp" with input as object.union({"verdict": "false_positive", "confidence": 0.9}, fp_ev)
}

test_fp_needs_a_concrete_reason if {
	triage.classification == "review" with input as {
		"verdict": "false_positive", "confidence": 0.95,
		"sanitization_found": "unsure", "attack_feasible": "unsure", "evidence_level": "strong",
	}
}

test_fp_needs_enough_evidence if {
	triage.classification == "review" with input as object.union(
		{"verdict": "false_positive", "confidence": 0.95},
		object.union(fp_ev, {"evidence_level": "limited"}),
	)
}

test_infeasible_attack_is_a_reason if {
	triage.classification == "fp" with input as {
		"verdict": "false_positive", "confidence": 0.9,
		"sanitization_found": "no", "attack_feasible": "no", "evidence_level": "moderate",
	}
}

test_contradictory_tp_goes_to_review if {
	triage.classification == "review" with input as {"verdict": "true_positive", "confidence": 0.9, "attack_feasible": "no"}
}

test_unsure_fp_stays_visible if {
	triage.classification == "review" with input as {"verdict": "false_positive", "confidence": 0.6}
}

test_uncertain_is_review if triage.classification == "review" with input as {"verdict": "uncertain", "confidence": 0.99}

test_missing_verdict_fails_safe_to_tp if triage.classification == "tp" with input as {}

test_batch if {
	got := triage.classifications with input as {"records": [
		{"key": "a", "verdict": "true_positive", "confidence": 0.9},
		object.union({"key": "b", "verdict": "false_positive", "confidence": 0.95}, fp_ev),
	]}
	got == {"a": "tp", "b": "fp"}
}

test_threshold_override if {
	triage.classification == "review" with input as object.union({"verdict": "false_positive", "confidence": 0.9}, fp_ev)
		with data.ouroborosast.overrides as {"fp_min_confidence": 0.95}
}

# --- rule change --------------------------------------------------------------------

clean_mutation := {
	"id_changed": false, "mode_changed": false, "severity_downgraded": false,
	"languages_removed": [], "paths_changed": false, "paths_exclude_added": false,
	"cwe_removed": [], "positive_patterns_removed": [], "positive_patterns_added": [],
	"negative_constraints_added": ["$X.escape(...)"], "has_autofix": false, "unchanged": false,
}

good_change := {
	"validation": {
		"schema_valid": true, "opengrep_valid": true,
		"upstream_tests": {"passed": true}, "proposal_tests": {"passed": true},
		"fps_removed": ["k1"], "tps_lost": [], "new_findings": [], "new_findings_fp": 0,
		"mutation": clean_mutation,
	},
	"judge": {"decision": "approve", "posture_impact": "neutral", "overfitting_risk": "low", "generalizes": true},
}

test_good_change_allowed if rule_change.decision.allow with input as good_change

test_lost_tp_denied if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/validation/tps_lost", "value": ["k9"]}])
	not d.allow
	"lost 1 known true positive(s) on target" in d.reasons
}

test_paths_exclude_denied if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/validation/mutation/paths_changed", "value": true}])
	not d.allow
}

test_severity_downgrade_denied if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/validation/mutation/severity_downgraded", "value": true}])
	not d.allow
}

test_judge_veto if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/judge/decision", "value": "reject"}])
	not d.allow
}

test_judge_approval_not_sufficient if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/validation/upstream_tests/passed", "value": false}])
	not d.allow
}

test_removed_positive_pattern_needs_upstream_tests if {
	i := json.patch(good_change, [
		{"op": "replace", "path": "/validation/upstream_tests", "value": null},
		{"op": "replace", "path": "/validation/mutation/positive_patterns_removed", "value": ["eval($X)"]},
	])
	d := rule_change.decision with input as i
	"positive patterns removed without upstream regression tests" in d.reasons
}

test_missing_proposal_tests_fail_closed if {
	d := rule_change.decision with input as json.patch(good_change, [{"op": "replace", "path": "/validation/proposal_tests", "value": null}])
	not d.allow
}

# --- new rule -----------------------------------------------------------------------

good_rule := {
	"feasible": true,
	"existing_ids": ["other"],
	"facts": {
		"id": "ouroborosast.nosql-injection", "namespaced": true, "has_cwe": true, "has_message": true,
		"severity": "ERROR", "languages": ["javascript"], "has_autofix": false, "has_paths": false,
	},
	"validation": {
		"schema_valid": true, "opengrep_valid": true, "proposal_tests": {"passed": true},
		"targeted_hit": true, "new_findings_fp": 0,
	},
	"judge": {"decision": "approve", "posture_impact": "improves", "overfitting_risk": "low", "generalizes": true},
}

test_good_rule_allowed if new_rule.decision.allow with input as good_rule

test_rule_must_hit_target if {
	d := new_rule.decision with input as json.patch(good_rule, [{"op": "replace", "path": "/validation/targeted_hit", "value": false}])
	not d.allow
}

test_noisy_rule_denied if {
	d := new_rule.decision with input as json.patch(good_rule, [{"op": "replace", "path": "/validation/new_findings_fp", "value": 2}])
	not d.allow
}

test_unnamespaced_denied if {
	d := new_rule.decision with input as json.patch(good_rule, [{"op": "replace", "path": "/facts/namespaced", "value": false}])
	not d.allow
}

test_id_collision_denied if {
	d := new_rule.decision with input as json.patch(good_rule, [{"op": "replace", "path": "/existing_ids", "value": ["ouroborosast.nosql-injection"]}])
	not d.allow
}

# --- loop ---------------------------------------------------------------------------

test_converged if {
	d := loop.decision with input as {"iteration": 0, "max_iterations": 3, "previous_accepted": 0, "open_targets": 5, "metrics": {"fp_rate": 0.1, "fn_rate": 0.0}}
	d == {"continue": false, "reason": "converged"}
}

test_continue if {
	d := loop.decision with input as {"iteration": 1, "max_iterations": 3, "previous_accepted": 1, "open_targets": 5, "metrics": {"fp_rate": 0.5, "fn_rate": 0.0}}
	d.continue
}

test_max_iterations if {
	d := loop.decision with input as {"iteration": 3, "max_iterations": 3, "previous_accepted": 1, "open_targets": 5, "metrics": {"fp_rate": 0.5, "fn_rate": 0.5}}
	d.reason == "max_iterations"
}

test_stalled if {
	d := loop.decision with input as {"iteration": 2, "max_iterations": 5, "previous_accepted": 0, "open_targets": 0, "metrics": {"fp_rate": 0.5, "fn_rate": 0.5}}
	d.reason == "stalled"
}

test_candidate_eligibility if {
	got := triage.eligible with input as {"records": [{"key": "a", "confidence": 0.9}, {"key": "b", "confidence": 0.2}]}
	got == {"a"}
}

# --- suppression ledger --------------------------------------------------------------

sup_ok := {
	"key": "k", "classification": "fp", "confidence": 0.95, "severity": "WARNING",
	"cwe": ["CWE-1004: Sensitive Cookie Without HttpOnly"], "tune_status": "untunable", "rule_fp_count": 1,
	"evidence_level": "strong",
}

test_suppression_moderate_evidence_needs_human if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/evidence_level", "value": "moderate"}])
	d.outcome == "human"
}

test_suppression_auto if {
	d := suppression.decision with input as sup_ok
	d.outcome == "auto"
	d.ttl_days == 90
}

test_suppression_not_fp_denied if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/classification", "value": "review"}])
	d.outcome == "deny"
}

test_suppression_deferred_while_tunable if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/tune_status", "value": "open"}])
	d.outcome == "defer"
}

test_suppression_noisy_rule_needs_tier_review if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/rule_fp_count", "value": 26}])
	d.outcome == "rule_review"
}

test_suppression_high_risk_cwe_needs_human if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/cwe", "value": ["CWE-89: SQL Injection"]}])
	d.outcome == "human"
	"high-risk weakness CWE-89: SQL Injection requires a named approver" in d.reasons
}

test_suppression_error_severity_needs_human if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/severity", "value": "ERROR"}])
	d.outcome == "human"
}

test_suppression_mid_confidence_needs_human if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "replace", "path": "/confidence", "value": 0.85}])
	d.outcome == "human"
}

test_suppression_batch if {
	got := suppression.decisions with input as {"records": [sup_ok]}
	got.k.outcome == "auto"
}

# --- Snyk Code custom sanitizers ----------------------------------------------------

san_ok := {
	"feasible": true,
	"clears": ["k1"],
	"checks": {
		"defined_in_repo": true, "definition_found": true, "fqn_ends_with_name": true,
		"used_on_flows": true, "rule_keys_match": true, "first_party": true,
	},
	"judge": {"decision": "approve", "posture_impact": "neutral", "overfitting_risk": "low", "generalizes": true},
}

test_sanitizer_allowed if snyk_sanitizer.decision.allow with input as san_ok

test_sanitizer_needs_definition if {
	d := snyk_sanitizer.decision with input as json.patch(san_ok, [{"op": "replace", "path": "/checks/definition_found", "value": false}])
	not d.allow
}

test_sanitizer_broad_rule_keys_denied if {
	d := snyk_sanitizer.decision with input as json.patch(san_ok, [{"op": "replace", "path": "/checks/rule_keys_match", "value": false}])
	"rule keys broader than the findings support" in d.reasons
}

test_sanitizer_judge_veto if {
	d := snyk_sanitizer.decision with input as json.patch(san_ok, [{"op": "replace", "path": "/judge/posture_impact", "value": "degrades"}])
	not d.allow
}

test_suppression_deferred_for_pending_sanitizer if {
	d := suppression.decision with input as json.patch(sup_ok, [{"op": "add", "path": "/fix_pending", "value": "sanitizer"}])
	d.outcome == "defer"
}

test_new_rule_php_allowed if {
	new_rule.decision.allow with input as json.patch(good_rule, [{"op": "replace", "path": "/facts/languages", "value": ["php"]}])
}

test_new_rule_unknown_language_denied if {
	d := new_rule.decision with input as json.patch(good_rule, [{"op": "replace", "path": "/facts/languages", "value": ["cobol"]}])
	not d.allow
}

# --- CI gate ---------------------------------------------------------------------------

test_gate_passes_without_errors if {
	d := gate.decision with input as {"counts": {"ERROR": 0, "WARNING": 12, "INFO": 3}, "ledger_ok": true, "expired": 0}
	d.pass
}

test_gate_fails_on_unsuppressed_error if {
	d := gate.decision with input as {"counts": {"ERROR": 2, "WARNING": 0, "INFO": 0}, "ledger_ok": true, "expired": 0}
	not d.pass
	"2 unsuppressed ERROR finding(s), limit 0" in d.reasons
}

test_gate_warning_limit_override if {
	d := gate.decision with input as {"counts": {"ERROR": 0, "WARNING": 6}, "ledger_ok": true, "expired": 0}
		with data.ouroborosast.overrides as {"gate_max": {"ERROR": 0, "WARNING": 5}}
	not d.pass
}

test_gate_bad_ledger_warns if {
	d := gate.decision with input as {"counts": {"ERROR": 0}, "ledger_ok": false, "expired": 1}
	d.pass
	count(d.warnings) == 2
}

test_sanitizer_must_be_exported if {
	d := snyk_sanitizer.decision with input as json.patch(san_ok, [{"op": "add", "path": "/checks/exported", "value": false}])
	not d.allow
}

test_gate_blocks_critical_dependencies if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"sca": {"ran": true, "counts": {"critical": 2, "high": 40, "medium": 9, "low": 1}, "error": ""},
	}
	not d.pass
	"2 unsuppressed critical dependency issue(s), limit 0" in d.reasons
}

test_gate_high_dependencies_report_only_by_default if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"sca": {"ran": true, "counts": {"critical": 0, "high": 40}, "error": ""},
	}
	d.pass
}

test_gate_sca_failure_fails_closed if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"sca": {"ran": false, "counts": {}, "error": "snyk test failed (rc=2): auth", "no_manifest": false},
	}
	not d.pass
}

test_gate_snyk_code_failure_fails_closed if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"snyk_code": {"ran": false, "error": "snyk code test failed (rc=2): Authentication error"},
	}
	not d.pass
}

test_gate_snyk_code_ran_passes if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"snyk_code": {"ran": true, "error": ""},
	}
	d.pass
}

test_gate_no_manifest_warns_only if {
	d := gate.decision with input as {
		"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0,
		"sca": {"ran": false, "counts": {}, "error": "no supported manifest found", "no_manifest": true},
	}
	d.pass
	count(d.warnings) == 1
}

# --- CodeQL ---------------------------------------------------------------------------------

codeql_gate(state) := {
	"counts": {"ERROR": 0}, "ledger_ok": true, "expired": 0, "sca": null, "snyk_code": null, "codeql": state,
}

test_gate_fails_closed_when_codeql_did_not_run if {
	d := gate.decision with input as codeql_gate({"ran": false, "error": "codeql CLI not found"})
	not d.pass
	some r in d.reasons
	contains(r, "CodeQL was requested but did not run: codeql CLI not found")
}

test_gate_passes_when_codeql_ran_or_was_not_requested if {
	ran := gate.decision with input as codeql_gate({"ran": true, "error": ""})
	ran.pass
	off := gate.decision with input as codeql_gate(null)
	off.pass
}
