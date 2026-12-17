const config = require('config')

module.exports.a = function a () {
  return (req, res) => {
    // ruleid: ouroborosast.exposure-of-entire-config-object-in-response
    res.json({ config })
  }
}

module.exports.b = function b () {
  return (req, res) => {
    // ruleid: ouroborosast.exposure-of-entire-config-object-in-response
    res.json(config)
  }
}

module.exports.c = function c () {
  return (req, res) => {
    // ruleid: ouroborosast.exposure-of-entire-config-object-in-response
    res.send({ settings: config })
  }
}

module.exports.d = function d () {
  return (req, res) => {
    // ok: ouroborosast.exposure-of-entire-config-object-in-response
    res.json({ name: config.get('application.name') })
  }
}

module.exports.e = function e () {
  return (req, res) => {
    const pub = { logo: config.get('application.logo') }
    // ok: ouroborosast.exposure-of-entire-config-object-in-response
    res.json(pub)
  }
}
