const express = require('express')
const app = express()
const router = express.Router()

// ruleid: ouroborosast.express-sensitive-route-missing-authentication
app.get('/rest/admin/application-configuration', appConfiguration())

// ruleid: ouroborosast.express-sensitive-route-missing-authentication
app.get('/metrics', metrics.serveMetrics())

// ruleid: ouroborosast.express-sensitive-route-missing-authentication
router.post('/internal/reload', (req, res) => {
  res.json({ ok: true })
})

// ok: ouroborosast.express-sensitive-route-missing-authentication
app.get('/rest/admin/application-configuration', insecurity.isAuthorized(), appConfiguration())

// ok: ouroborosast.express-sensitive-route-missing-authentication
app.get('/metrics', requireAuth, requireRole('admin'), metrics.serveMetrics())

// ok: ouroborosast.express-sensitive-route-missing-authentication
app.get('/rest/products/search', search())

// ok: ouroborosast.express-sensitive-route-missing-authentication
app.post('/api/admin/Products', insecurity.isAuthorized())

// ok: ouroborosast.express-sensitive-route-missing-authentication
app.get('/admin/users', (req, res) => {
  if (!req.session.user) return res.sendStatus(401)
  res.json([])
})
