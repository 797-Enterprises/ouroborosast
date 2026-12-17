const crypto = require('crypto')

// ruleid: ouroborosast/weak-hash-algorithm
exports.hash = data => crypto.createHash('md5').update(data).digest('hex')

function legacyDigest (value) {
  // ruleid: ouroborosast/weak-hash-algorithm
  return crypto.createHash('sha1').update(value).digest('hex')
}

function fileChecksum (value) {
  // ok: ouroborosast/weak-hash-algorithm
  return crypto.createHash('sha256').update(value).digest('hex')
}

function strongDigest (value) {
  // ok: ouroborosast/weak-hash-algorithm
  return crypto.createHash('sha512').update(value).digest('hex')
}
