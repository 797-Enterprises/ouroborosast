const crypto = require('crypto')

// ruleid: ouroborosast.weak-hash-algorithm-createhash
exports.hash = data => crypto.createHash('md5').update(data).digest('hex')

function sha1Digest (value) {
  // ruleid: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHash('sha1').update(value).digest('hex')
}

function md5Again (value) {
  // ruleid: ouroborosast.weak-hash-algorithm-createhash
  const h = crypto.createHash("md5")
  return h.update(value).digest('hex')
}

function strongDigest (value) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHash('sha256').update(value).digest('hex')
}

function signature (value, key) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHmac('sha256', key).update(value).digest('hex')
}

function sha512Digest (value) {
  // ok: ouroborosast.weak-hash-algorithm-createhash
  return crypto.createHash('sha512').update(value).digest('hex')
}
