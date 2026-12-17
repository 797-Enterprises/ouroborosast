const express = require('express')
const cookieParser = require('cookie-parser')
const app = express()

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser('kekse'))

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(['secret1', 'secret2']))

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(require('cookie-parser')('hunter2'))

// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(process.env.COOKIE_SECRET))

// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser())

const secret = loadSecret()
// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(secret))
