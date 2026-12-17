const express = require('express')
const cors = require('cors')
const app = express()

// ruleid: ouroborosast.permissive-cross-origin-policy
app.use(cors())

// ruleid: ouroborosast.permissive-cross-origin-policy
app.options('*', cors())

// ruleid: ouroborosast.permissive-cross-origin-policy
app.use(cors({ origin: '*' }))

// ruleid: ouroborosast.permissive-cross-origin-policy
app.use(cors({ origin: true, credentials: true }))

app.get('/me', (req, res) => {
  const response = { user: { id: 1 } }
  // ruleid: ouroborosast.permissive-cross-origin-policy
  res.jsonp(response)
})

app.get('/safe', (req, res) => {
  // ok: ouroborosast.permissive-cross-origin-policy
  res.json({ ok: true })
})

// ok: ouroborosast.permissive-cross-origin-policy
app.use(cors({ origin: 'https://app.example.com' }))

// ok: ouroborosast.permissive-cross-origin-policy
app.use(cors({ origin: ['https://a.example.com', 'https://b.example.com'] }))
