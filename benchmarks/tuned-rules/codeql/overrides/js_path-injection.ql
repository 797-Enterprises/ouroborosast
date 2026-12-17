/**
 * @name Uncontrolled data used in path expression
 * @description Accessing paths influenced by users can allow an attacker to access
 *              unexpected resources.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id js/path-injection
 * @tags security
 *       external/cwe/cwe-022
 *       external/cwe/cwe-023
 *       external/cwe/cwe-036
 *       external/cwe/cwe-073
 *       external/cwe/cwe-099
 */

import javascript
import semmle.javascript.security.dataflow.TaintedPathQuery
import semmle.javascript.security.dataflow.TaintedPathCustomizations
import DataFlow::DeduplicatePathGraph<TaintedPathFlow::PathNode, TaintedPathFlow::PathGraph>

/**
 * Holds if `a` and `b` are structurally identical expressions built only from
 * variable reads, literals, property/index accesses and side-effect free
 * string/array methods, so that evaluating both yields the same value.
 */
private predicate samePureExpr(Expr a, Expr b) {
  a.(VarAccess).getVariable() = b.(VarAccess).getVariable()
  or
  a.(Literal).getRawValue() = b.(Literal).getRawValue()
  or
  samePureExpr(a.(NegExpr).getOperand(), b.(NegExpr).getOperand())
  or
  exists(DotExpr da, DotExpr db | da = a and db = b |
    da.getPropertyName() = db.getPropertyName() and
    samePureExpr(da.getBase(), db.getBase())
  )
  or
  exists(IndexExpr ia, IndexExpr ib | ia = a and ib = b |
    samePureExpr(ia.getBase(), ib.getBase()) and
    samePureExpr(ia.getIndex(), ib.getIndex())
  )
  or
  exists(MethodCallExpr ma, MethodCallExpr mb | ma = a and mb = b |
    ma.getMethodName() = mb.getMethodName() and
    ma.getMethodName() in ["split", "slice", "toLowerCase", "toUpperCase", "trim", "substring", "substr", "toString"] and
    ma.getNumArgument() = mb.getNumArgument() and
    samePureExpr(ma.getReceiver(), mb.getReceiver()) and
    forall(int i | i in [0 .. ma.getNumArgument() - 1] |
      samePureExpr(ma.getArgument(i), mb.getArgument(i))
    )
  )
}

/**
 * The consequent of `["lit", ...].includes(x) ? x : ...` where `x` is the same pure
 * expression in both places and the literals contain no path separators or `..`.
 * The value can then only be one of the safe literals.
 */
private class AllowlistedTernarySanitizer extends TaintedPath::Sanitizer {
  AllowlistedTernarySanitizer() {
    exists(ConditionalExpr cond, MethodCallExpr call, ArrayExpr arr |
      this.asExpr() = cond.getConsequent() and
      call = cond.getCondition().getUnderlyingValue() and
      call.getMethodName() = "includes" and
      call.getNumArgument() = 1 and
      arr = call.getReceiver() and
      arr.getSize() > 0 and
      forall(Expr e | e = arr.getAnElement() |
        e instanceof StringLiteral and
        not e.getStringValue().regexpMatch(".*(\\.\\.|/|\\\\).*")
      ) and
      samePureExpr(call.getArgument(0), cond.getConsequent())
    )
  }
}

from PathNode source, PathNode sink
where TaintedPathFlow::flowPath(source.getAnOriginalPathNode(), sink.getAnOriginalPathNode())
select sink.getNode(), source, sink, "This path depends on a $@.", source.getNode(),
  "user-provided value"
