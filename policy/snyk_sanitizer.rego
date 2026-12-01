# METADATA
# title: Snyk Code custom sanitizer proposals
# description: |
#   Gates which LLM-proposed Snyk Code custom sanitizers reach snyk-sanitizers.yaml.
#   An accepted proposal is still only a proposal: Rule Extensions are Group-wide and
#   immutable once published, so a person creates and impact-tests them in Snyk.
package ouroborosast.snyk_sanitizer

default decision := {"allow": false, "reasons": ["policy: no decision"]}

decision := {"allow": count(deny) == 0, "reasons": sort([r | some r in deny])}

c := input.checks

deny contains "proposer found no first-party sanitizing function" if not input.feasible

deny contains "function is not defined in a repository file" if not c.defined_in_repo

deny contains "function is not exported/public (Snyk Rule Extensions cannot resolve it)" if {
	object.get(c, "exported", true) == false
}

deny contains "function definition not found where claimed" if not c.definition_found

deny contains "fully qualified name does not end with the function name" if not c.fqn_ends_with_name

deny contains "function does not appear on every claimed data flow" if not c.used_on_flows

deny contains "rule keys broader than the findings support" if not c.rule_keys_match

deny contains "function is outside first-party code (excluded path)" if not c.first_party

deny contains "proposal clears no findings" if count(input.clears) == 0

deny contains "judge did not approve" if input.judge.decision != "approve"

deny contains "judge assessed security posture as degraded" if input.judge.posture_impact == "degrades"

deny contains "judge assessed overfitting risk as high" if input.judge.overfitting_risk == "high"
