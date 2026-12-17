/**
 * @name Archive extraction with adm-zip of untrusted archive (Zip Slip)
 * @description Extracting an attacker-supplied archive with adm-zip's extractAllTo/extractEntryTo does not guarantee that entry names containing '../' are rejected on vulnerable versions, allowing files to be written outside the target directory. Validate each entry name (resolve it against the target directory and verify it stays inside) and extract entries manually, and use an up-to-date adm-zip version.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id ouroborosast/admzip-untrusted-archive-extraction
 * @tags security
 *       external/cwe/cwe-022
 */

import javascript

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
    or
    exists(DataFlow::PropRead p |
      p = source and
      p.getPropertyName() = "files" and
      p.getBase().getALocalSource().(DataFlow::ParameterNode).getName() in ["req", "request"]
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::InvokeNode inv, DataFlow::MethodCallNode m |
      inv = DataFlow::moduleImport("adm-zip").getAnInvocation() and
      sink = inv.getArgument(0) and
      m.getMethodName() in ["extractAllTo", "extractAllToAsync", "extractEntryTo"] and
      inv.flowsTo(m.getReceiver())
    )
  }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Untrusted archive from $@ is extracted with adm-zip without entry path validation.",
  source.getNode(), "user-controlled input"
