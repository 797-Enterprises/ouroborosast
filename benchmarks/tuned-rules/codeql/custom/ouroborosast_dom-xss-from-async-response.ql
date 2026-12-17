/**
 * @name DOM XSS from asynchronous response data
 * @description Data received in an asynchronous callback (for example an HTTP response passed to subscribe or then) is written to the DOM as HTML via document.write or innerHTML without sanitisation. If the response contains attacker-controlled content, script runs in the application's origin. Use textContent, or sanitise the markup with a real HTML sanitiser such as DOMPurify before writing it.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision medium
 * @id ouroborosast/dom-xss-from-async-response
 * @tags security
 *       external/cwe/cwe-079
 */

import javascript

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(DataFlow::MethodCallNode m |
      m.getMethodName() in ["subscribe", "then"] and
      node = m.getArgument(0).(DataFlow::FunctionNode).getParameter(0)
    )
  }

  predicate isSink(DataFlow::Node node) {
    exists(DataFlow::MethodCallNode c, DataFlow::Node r |
      c.getMethodName() in ["write", "writeln"] and
      r = c.getReceiver() and
      (
        r = DataFlow::globalVarRef("document") or
        r.(DataFlow::PropRef).getPropertyName() = "document"
      ) and
      node = c.getArgument(0)
    )
    or
    exists(DataFlow::PropWrite w |
      w.getPropertyName() in ["innerHTML", "outerHTML"] and
      node = w.getRhs()
    )
  }

  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::globalVarRef("DOMPurify").getAMethodCall("sanitize")
    or
    node = API::moduleImport("dompurify").getMember("sanitize").getACall()
    or
    node = API::moduleImport("dompurify").getACall()
  }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "HTML written to the DOM from $@ without sanitisation.", source.getNode(),
  "asynchronous response data"
