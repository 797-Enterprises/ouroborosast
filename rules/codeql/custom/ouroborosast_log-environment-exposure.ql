/**
 * @name Logging of entire environment or service credentials
 * @description Writing the whole process environment or a cloud-foundry application environment (which contains bound service credentials such as database URLs with passwords) to logs exposes secrets to anyone with log access. Log only specific non-sensitive values, or redact secrets before logging.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id ouroborosast/log-environment-exposure
 * @tags security
 *       external/cwe/cwe-532
 *       external/cwe/cwe-200
 */

import javascript

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    node = DataFlow::globalVarRef("process").getAPropertyRead("env")
    or
    node = DataFlow::moduleImport("cfenv").getAMemberCall("getAppEnv")
    or
    exists(DataFlow::SourceNode appEnv |
      appEnv = DataFlow::moduleImport("cfenv").getAMemberCall("getAppEnv") and
      node = appEnv.getAMemberCall(["getServices", "getServiceCreds"])
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(DataFlow::CallNode c |
      c = DataFlow::globalVarRef("console").getAMemberCall(["log", "info", "warn", "error", "debug"]) and
      node = c.getAnArgument()
    )
  }

  predicate isBarrier(DataFlow::Node node) {
    // reading a single property of the environment is not the whole environment
    exists(DataFlow::PropRead r | r = node and isSource(r.getBase()))
  }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Logging of entire environment data that may contain secrets, from $@.", source.getNode(), "this source"
