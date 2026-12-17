var express = require('express')
var typeorm = require('typeorm')

var router = express.Router()
module.exports = router

router.post('/a', async (req, res) => {
  const repo = typeorm.getConnection('mysql').getRepository('Users')
  const user = {}
  user.name = req.body.name
  // ruleid: ouroborosast/mass-assignment-privileged-field
  user.role = req.body.role
  await repo.save(user)
  res.sendStatus(200)
})

router.post('/b', async (req, res) => {
  const repo = typeorm.getConnection('mysql').getRepository('Users')
  const account = {}
  account.email = req.body.email
  // ruleid: ouroborosast/mass-assignment-privileged-field
  account.isAdmin = req.query.admin
  await repo.insert(account)
  res.sendStatus(200)
})

router.post('/c', async (req, res) => {
  const repo = typeorm.getConnection('mysql').getRepository('Users')
  const user = {}
  user.name = req.body.name
  // ok: ouroborosast/mass-assignment-privileged-field
  user.role = 'user'
  await repo.save(user)
  res.sendStatus(200)
})

router.post('/d', async (req, res) => {
  const user = {}
  // ok: ouroborosast/mass-assignment-privileged-field
  user.role = req.body.role
  res.json(user)
})

router.post('/e', async (req, res) => {
  const repo = typeorm.getConnection('mysql').getRepository('Users')
  const user = {}
  // ok: ouroborosast/mass-assignment-privileged-field
  user.name = req.body.name
  await repo.save(user)
  res.sendStatus(200)
})
