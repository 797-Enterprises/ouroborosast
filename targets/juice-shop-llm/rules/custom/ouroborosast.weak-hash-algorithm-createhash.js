const crypto = require('crypto')
const { createHash } = require('crypto')

// ruleid: ouroborosast.weak-hash-algorithm-createhash
exports.hash = data => crypto.createHash('md5').update(data).digest('hex')

function legacySha1 (data) {
  // ruleid: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHash("sha1").update(data).digest('hex')
}

function destructured (data) {
  // ruleid: ouroborosast.weak-hash-algorithm-createhash
  return createHash('MD5').update(data).digest('hex')
}

function strong (data) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHash('sha256').update(data).digest('hex')
}

function strongest (data) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return createHash('sha512').update(data).digest('hex')
}

function hmacOk (data, key) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHmac('sha256', key).update(data).digest('hex')
}
