/**
 * @name Angular sanitization bypass with dynamic value
 * @description Calling DomSanitizer.bypassSecurityTrust* with a non-constant value disables Angular's built-in sanitization. If the value contains attacker-influenced data (API responses, URL parameters, tokens), this leads to cross-site scripting. Avoid the bypass, rely on Angular's default sanitization, or strictly encode/sanitize the value before trusting it.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision medium
 * @id ouroborosast/angular-sanitizer-bypass-dynamic-value
 * @tags security
 *       external/cwe/cwe-079
 */

import javascript

from DataFlow::MethodCallNode call, string name
where
  name = call.getMethodName() and
  name in [
      "bypassSecurityTrustHtml", "bypassSecurityTrustScript", "bypassSecurityTrustStyle",
      "bypassSecurityTrustUrl", "bypassSecurityTrustResourceUrl"
    ] and
  not exists(call.getArgument(0).getStringValue())
select call,
  "Call to " + name + " with a non-constant value disables Angular sanitization and may lead to cross-site scripting."
