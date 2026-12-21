var express = require('express')
var router = express.Router()

router.post('/', async (req, res) => {
  const user = {}
  user.name = req.body.name
  // ruleid: ouroborosast.mass-assignment-privileged-field-from-request-body
  user.role = req.body.role
  await repo.save(user)
})

router.post('/b', async (req, res) => {
  // ruleid: ouroborosast.mass-assignment-privileged-field-from-request-body
  const u = { name: req.body.name, isAdmin: req.body.isAdmin }
  await repo.save(u)
})

router.post('/c', async (req, res) => {
  const user = {}
  // ok: ouroborosast.mass-assignment-privileged-field-from-request-body
  user.role = 'user'
  // ok: ouroborosast.mass-assignment-privileged-field-from-request-body
  user.name = req.body.name
  await repo.save(user)
})

router.post('/d', async (req, res) => {
  const allowed = ['user', 'editor']
  // ok: ouroborosast.mass-assignment-privileged-field-from-request-body
  const u = { name: req.body.name, role: allowed.includes(req.body.role) ? req.body.role : 'user' }
  await repo.save(u)
})
