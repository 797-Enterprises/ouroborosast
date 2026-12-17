/**
 * @name Use of a weak hash algorithm
 * @description Hashing with MD5 or SHA-1 is fast and collision-prone. If the digest protects passwords or other credentials, leaked hashes can be cracked quickly with rainbow tables or brute force. Use a slow, salted key derivation function such as bcrypt, scrypt, argon2 or PBKDF2 for passwords, and SHA-256 or stronger for integrity checks.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id ouroborosast/weak-hash-algorithm
 * @tags security
 *       external/cwe/cwe-327
 *       external/cwe/cwe-328
 */

import javascript

from DataFlow::CallNode call, string algo
where
  call = DataFlow::moduleImport("crypto").getAMemberCall("createHash") and
  algo = call.getArgument(0).getStringValue() and
  algo.toLowerCase().regexpMatch("md[245]|sha-?1|ripemd.*")
select call, "Weak hash algorithm '" + algo + "' is used; it is unsuitable for password or credential hashing."
