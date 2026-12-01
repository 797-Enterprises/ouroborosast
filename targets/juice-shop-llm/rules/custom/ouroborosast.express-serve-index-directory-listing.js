const express = require('express')
const serveIndex = require('serve-index')
const app = express()

function requireAuth (req, res, next) { next() }

// ruleid: ouroborosast.express-serve-index-directory-listing
app.use('/support/logs', serveIndex('logs', { icons: true, view: 'details' }))

// ruleid: ouroborosast.express-serve-index-directory-listing
app.use('/ftp', requireAuth, serveIndex('ftp', { icons: true }))

// ok: ouroborosast.express-serve-index-directory-listing
app.use('/public', express.static('public'))

function listIndex (dir) { return (req, res) => res.send(dir) }
// ok: ouroborosast.express-serve-index-directory-listing
app.use('/docs', requireAuth, listIndex('docs'))
