/**
 * @name Hard-coded credential or secret in source
 * @description Credentials, session secrets and tokens embedded as string literals can be read by anyone with access to the source and cannot be rotated without a code change. Load them from environment variables or a secret store instead.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id ouroborosast/hardcoded-credentials-in-source
 * @tags security
 *       external/cwe/cwe-798
 *       external/cwe/cwe-259
 */

import javascript

/** Placeholder-like or label-like values that are not real credentials. */
bindingset[v]
predicate isPlaceholder(string v) {
  v.regexpMatch("(?i)(password|passwd|secret|token|username|user|name|\\**|x+|<.*>|.*\\$\\{.*|\\{\\{.*)")
}

/** A password-like literal that has no whitespace (so it is not a UI label or message). */
bindingset[v]
predicate plausiblePassword(string v) {
  v.length() >= 3 and
  not v.regexpMatch(".*\\s.*") and
  not isPlaceholder(v)
}

/** A long, token-like literal containing letters and digits. */
bindingset[v]
predicate plausibleToken(string v) {
  v.length() >= 16 and
  not v.regexpMatch(".*\\s.*") and
  v.regexpMatch(".*[0-9].*") and
  v.regexpMatch(".*[A-Za-z].*") and
  not v.regexpMatch("(?i)(https?:|/|\\./).*") and
  not v.regexpMatch(".*\\$\\{.*")
}

bindingset[n]
predicate secretName(string n) {
  n.regexpMatch("(?i).*(secret|token|api_?key|apikey|passw(or)?d|private_?key|auth_?key)")
}

predicate hardcoded(Expr e, string msg) {
  // password next to a literal user name in an object literal
  exists(DataFlow::ObjectLiteralNode obj, DataFlow::Node val, DataFlow::Node u, string pn, string un |
    obj.hasPropertyWrite(pn, val) and
    pn.regexpMatch("(?i)(password|passwd|pwd)") and
    plausiblePassword(val.getStringValue()) and
    val.asExpr() instanceof StringLiteral and
    obj.hasPropertyWrite(un, u) and
    un.regexpMatch("(?i)(user|username|user_?name|name|login|email|account|uid)") and
    u.asExpr() instanceof StringLiteral and
    u.getStringValue() != "" and
    e = val.asExpr() and
    msg = "Hard-coded password in source code."
  )
  or
  // secret-named property with a token-like literal
  exists(DataFlow::ObjectLiteralNode obj, DataFlow::Node val, string pn |
    obj.hasPropertyWrite(pn, val) and
    secretName(pn) and
    val.asExpr() instanceof StringLiteral and
    plausibleToken(val.getStringValue()) and
    e = val.asExpr() and
    msg = "Hard-coded secret '" + pn + "' in source code."
  )
  or
  // secret-named variable with a token-like literal
  exists(VariableDeclarator d, string n |
    n = d.getBindingPattern().(VarDecl).getName() and
    secretName(n) and
    d.getInit() instanceof StringLiteral and
    plausibleToken(d.getInit().(StringLiteral).getValue()) and
    e = d.getInit() and
    msg = "Hard-coded secret in variable '" + n + "'."
  )
  or
  // session secret passed to express-session
  exists(DataFlow::CallNode c, DataFlow::Node arg |
    c = DataFlow::moduleImport("express-session").getACall() and
    arg = c.getOptionArgument(0, "secret") and
    arg.asExpr() instanceof StringLiteral and
    arg.getStringValue() != "" and
    e = arg.asExpr() and
    msg = "Hard-coded session secret."
  )
  or
  // signing key passed to jsonwebtoken
  exists(DataFlow::CallNode c, DataFlow::Node arg |
    (
      c = DataFlow::moduleMember("jsonwebtoken", "sign").getACall() or
      c = DataFlow::moduleMember("jsonwebtoken", "verify").getACall()
    ) and
    arg = c.getArgument(1) and
    arg.asExpr() instanceof StringLiteral and
    arg.getStringValue() != "" and
    e = arg.asExpr() and
    msg = "Hard-coded JWT key."
  )
  or
  // password option passed to a database client
  exists(DataFlow::InvokeNode c, DataFlow::Node arg |
    (
      c = DataFlow::moduleMember("typeorm", "createConnection").getACall() or
      c = DataFlow::moduleMember("mysql", "createConnection").getACall() or
      c = DataFlow::moduleMember("mysql", "createPool").getACall() or
      c = DataFlow::moduleMember("mysql2", "createConnection").getACall() or
      c = DataFlow::moduleMember("mysql2", "createPool").getACall() or
      c = DataFlow::moduleMember("pg", "Client").getAnInstantiation() or
      c = DataFlow::moduleMember("pg", "Pool").getAnInstantiation()
    ) and
    arg = c.getOptionArgument(0, "password") and
    arg.asExpr() instanceof StringLiteral and
    arg.getStringValue() != "" and
    e = arg.asExpr() and
    msg = "Hard-coded database password."
  )
}

from Expr e, string msg
where hardcoded(e, msg)
select e, msg
