# METADATA
# title: Loop control
# description: |
#   Decides after each evaluation whether to run another tuning iteration.
#   Stops when both rates are within threshold ("converged"), when the iteration
#   budget is spent ("max_iterations"), or when the previous iteration accepted no
#   change and nothing new is left to try ("stalled").
package ouroborosast.loop

import data.ouroborosast.common.thresholds

m := input.metrics

converged if {
	m.fp_rate <= thresholds.fp_rate_max
	m.fn_rate <= thresholds.fn_rate_max
}

exhausted if input.iteration >= input.max_iterations

stalled if {
	input.iteration > 0
	input.previous_accepted == 0
	input.open_targets == 0
}

default decision := {"continue": true, "reason": "rates above threshold"}

decision := {"continue": false, "reason": "converged"} if converged

decision := {"continue": false, "reason": "max_iterations"} if {
	not converged
	exhausted
}

decision := {"continue": false, "reason": "stalled"} if {
	not converged
	not exhausted
	stalled
}

acceptable := converged
