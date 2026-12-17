/**
 * @name Password derived from a predictable, non-secret value
 * @description Deriving a password deterministically from a public identifier such as an email address or username (for example by reversing or base64-encoding it) lets anyone who knows the identifier compute the password and take over the account. Generate passwords with a cryptographically secure random generator, or require a user-chosen secret, instead.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id ouroborosast/predictable-derived-password
 * @tags security
 *       external/cwe/cwe-330
 *       external/cwe/cwe-326
 */

import javascript

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(DataFlow::PropRead r |
      r = source and
      r.getPropertyName().regexpMatch("(?i)(e-?mail|user-?name|login|user-?id)")
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::PropWrite w |
      w.getPropertyName().regexpMatch("(?i)(password|passwd|pwd|passwordRepeat)") and
      sink = w.getRhs()
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
    exists(DataFlow::CallNode c |
      (
        c = DataFlow::globalVarRef("btoa").getACall() or
        c = DataFlow::globalVarRef("Buffer").getAMemberCall("from")
      ) and
      pred = c.getArgument(0) and
      succ = c
    )
    or
    exists(DataFlow::MethodCallNode m |
      m.getMethodName() in [
          "reverse", "split", "join", "toString", "toLowerCase", "toUpperCase", "slice",
          "substring"
        ] and
      pred = m.getReceiver() and
      succ = m
    )
  }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Password is derived deterministically from a non-secret value $@.", source.getNode(),
  "read here"
