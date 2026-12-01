const express = require('express')
const cookieParser = require('cookie-parser')
const app = express()

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser('kekse'))

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(['old-secret', process.env.COOKIE_SECRET]))

// ruleid: ouroborosast.cookie-parser-hardcoded-secret
app.use(require('cookie-parser')('hunter2'))

// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(process.env.COOKIE_SECRET))

// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser())

const secret = config.get('cookieSecret')
// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser(secret))

// ok: ouroborosast.cookie-parser-hardcoded-secret
app.use(cookieParser([process.env.NEW_SECRET, process.env.OLD_SECRET]))
