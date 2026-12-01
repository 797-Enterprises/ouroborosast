const models = require('../models/index')

// vulnerable: cookie auth + body-driven state change, no CSRF token
module.exports.updateProfile = function updateProfile () {
  return (req, res, next) => {
    // ruleid: ouroborosast.express-cookie-auth-state-change-without-csrf-token
    const loggedInUser = authenticatedUsers.get(req.cookies.token)
    if (loggedInUser) {
      models.User.findByPk(loggedInUser.data.id).then(user => {
        user.update({ username: req.body.username })
        res.redirect('/profile')
      })
    } else {
      next(new Error('Blocked'))
    }
  }
}

// vulnerable: function expression variant
app.post('/email', function (req, res) {
  // ruleid: ouroborosast.express-cookie-auth-state-change-without-csrf-token
  const session = sessions[req.cookies.sid]
  session.user.email = req.body.email
  res.sendStatus(204)
})

// safe: CSRF token verified in handler
app.post('/safe-email', (req, res) => {
  // ok: ouroborosast.express-cookie-auth-state-change-without-csrf-token
  const session = sessions[req.cookies.sid]
  if (req.body._csrf !== req.csrfToken()) {
    return res.sendStatus(403)
  }
  session.user.email = req.body.email
  res.sendStatus(204)
})

// safe: handler does not read the request body (no state change from input)
app.get('/profile', (req, res) => {
  // ok: ouroborosast.express-cookie-auth-state-change-without-csrf-token
  const session = sessions[req.cookies.sid]
  res.json(session.user)
})

// safe: no cookie authentication (token in Authorization header)
app.post('/api/name', (req, res) => {
  // ok: ouroborosast.express-cookie-auth-state-change-without-csrf-token
  const user = verify(req.headers.authorization)
  user.name = req.body.name
  res.sendStatus(204)
})
