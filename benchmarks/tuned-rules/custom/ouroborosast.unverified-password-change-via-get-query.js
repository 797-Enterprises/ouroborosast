const express = require('express')
const app = express()

app.get('/change-password', (req, res) => {
  const newPassword = req.query.new
  // ruleid: ouroborosast.unverified-password-change-via-get-query
  user.update({ password: newPassword })
  res.sendStatus(200)
})

module.exports = function changePassword () {
  return ({ query, headers }, res, next) => {
    const current = query.current
    const newPassword = query.new
    models.User.findByPk(1).then(user => {
      // ruleid: ouroborosast.unverified-password-change-via-get-query
      user.update({ password: newPassword })
    })
  }
}

app.post('/change-password', csrfProtection, async (req, res) => {
  if (hash(req.body.current) !== req.user.password) return res.sendStatus(401)
  const newPassword = req.body.new
  // ok: ouroborosast.unverified-password-change-via-get-query
  await req.user.update({ password: newPassword })
  res.sendStatus(200)
})

app.get('/reset-default', (req, res) => {
  const filter = req.query.name
  // ok: ouroborosast.unverified-password-change-via-get-query
  user.update({ password: generateRandomPassword() })
  res.send(filter)
})
