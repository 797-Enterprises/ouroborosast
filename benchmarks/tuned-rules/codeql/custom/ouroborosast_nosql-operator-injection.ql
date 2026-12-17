/**
 * @name NoSQL and ORM operator injection from user-controlled input
 * @description Remote input that is concatenated into a MongoDB `$where` JavaScript expression, or that is parsed with `JSON.parse` and used as a condition value in an ORM `where` clause, lets an attacker inject code or query operators (for example `{"$ne": -1}`). Validate the type of the input (for example convert it with `Number()`), avoid `$where` with string building, and never place parsed JSON objects directly into query conditions.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.6
 * @precision medium
 * @id ouroborosast/nosql-operator-injection
 * @tags security
 *       external/cwe/cwe-943
 */

import javascript

/** Holds if `v` is a condition value inside the `where` option of an ORM query call. */
predicate ormWhereValue(DataFlow::Node v) {
  exists(DataFlow::MethodCallNode call, DataFlow::ObjectLiteralNode whereObj |
    call.getMethodName() in ["findAll", "findOne", "findAndCountAll", "destroy", "update", "count"] and
    whereObj.flowsTo(call.getOptionArgument(0, "where")) and
    v = whereObj.getAPropertyWrite().getRhs()
  )
}

/** Holds if `v` is the value of a `$where` property of an object literal. */
predicate dollarWhereValue(DataFlow::Node v) {
  exists(DataFlow::ObjectLiteralNode obj |
    v = obj.getAPropertyWrite("$where").getRhs()
  )
}

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    dollarWhereValue(sink)
    or
    exists(DataFlow::CallNode parse |
      parse = DataFlow::globalVarRef("JSON").getAMemberCall("parse") and
      exists(DataFlow::Node v | ormWhereValue(v) and parse.flowsTo(v)) and
      sink = parse.getArgument(0)
    )
  }

  predicate isBarrier(DataFlow::Node node) {
    exists(DataFlow::CallNode c |
      c = DataFlow::globalVarRef(["Number", "parseInt", "parseFloat"]).getACall() and
      node = c
    )
  }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "This query condition depends on a $@ and may allow operator or code injection.",
  source.getNode(), "user-provided value"
