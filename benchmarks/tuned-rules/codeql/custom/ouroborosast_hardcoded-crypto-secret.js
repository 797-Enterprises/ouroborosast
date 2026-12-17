const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const cookieParser = require('cookie-parser')
const express = require('express')
const fs = require('fs')

const app = express()
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIIabcdef\r\n-----END RSA PRIVATE KEY-----'

// ruleid: ouroborosast/hardcoded-crypto-secret
exports.hmac = data => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')

// ruleid: ouroborosast/hardcoded-crypto-secret
exports.authorize = (user = {}) => jwt.sign(user, privateKey, { algorithm: 'RS256' })

// ruleid: ouroborosast/hardcoded-crypto-secret
app.use(cookieParser('kekse'))

// ok: ouroborosast/hardcoded-crypto-secret
exports.hmacSafe = data => crypto.createHmac('sha256', process.env.HMAC_SECRET).update(data).digest('hex')

const loadedKey = fs.readFileSync('keys/private.pem', 'utf8')
// ok: ouroborosast/hardcoded-crypto-secret
exports.authorizeSafe = (user = {}) => jwt.sign(user, loadedKey, { algorithm: 'RS256' })

// ok: ouroborosast/hardcoded-crypto-secret
app.use(cookieParser(process.env.COOKIE_SECRET))
