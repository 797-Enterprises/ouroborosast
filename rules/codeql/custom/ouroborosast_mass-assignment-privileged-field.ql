/**
 * @name Mass assignment of privileged field from request data
 * @description Copying a request-controlled value into a privileged property (such as a role or admin flag) of an object that is then persisted allows clients to escalate privileges. Use an allow-list of assignable fields, ignore privileged fields from user input, and assign roles only on the server after an authorisation check.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id ouroborosast/mass-assignment-privileged-field
 * @tags security
 *       external/cwe/cwe-915
 */

import javascript

string privilegedName() {
  result in [
      "role", "roles", "isAdmin", "is_admin", "admin", "isStaff", "is_staff", "isSuperuser",
      "is_superuser", "permissions", "privileges", "userRole", "user_role"
    ]
}

predicate isPersisted(DataFlow::Node base) {
  exists(DataFlow::MethodCallNode c |
    c.getMethodName() in ["save", "insert", "create", "update", "upsert", "insertOne", "updateOne"] and
    c.getAnArgument().getALocalSource() = base.getALocalSource()
  )
}

module MassAssignConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::PropWrite w |
      w.getRhs() = sink and
      w.getPropertyName() = privilegedName() and
      isPersisted(w.getBase())
    )
  }
}

module Flow = TaintTracking::Global<MassAssignConfig>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Privileged field is assigned from $@ and then persisted, allowing mass assignment.",
  source.getNode(), "user-controlled input"
