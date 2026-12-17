/**
 * @name Hard-coded cryptographic secret
 * @description A string literal is used as an HMAC key, JWT signing key, cookie-signing secret or session secret. Anyone with access to the source can forge signed values or tokens, and the secret cannot be rotated without a code change. Load secrets from environment variables or a secret store instead.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id ouroborosast/hardcoded-crypto-secret
 * @tags security
 *       external/cwe/cwe-798
 *       external/cwe/cwe-259
 */

import javascript
import DataFlow

module HardcodedSecretConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    node.asExpr() instanceof StringLiteral and
    node.getStringValue().length() >= 4
  }

  predicate isSink(DataFlow::Node node) {
    node = DataFlow::moduleMember("crypto", "createHmac").getACall().getArgument(1)
    or
    node = DataFlow::moduleMember("jsonwebtoken", "sign").getACall().getArgument(1)
    or
    node = DataFlow::moduleMember("jsonwebtoken", "verify").getACall().getArgument(1)
    or
    node = DataFlow::moduleImport("cookie-parser").getACall().getArgument(0)
    or
    node = DataFlow::moduleImport("express-session").getACall().getOptionArgument(0, "secret")
  }
}

module Flow = TaintTracking::Global<HardcodedSecretConfig>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Hard-coded secret from $@ is used as a cryptographic key or signing secret.", source.getNode(),
  "this literal"
