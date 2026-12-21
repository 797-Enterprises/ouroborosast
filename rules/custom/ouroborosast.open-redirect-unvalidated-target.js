const express = require('express')
const app = express()

// helper receiving the redirect target as a parameter
function loginSuccess(redirectPage, session, res) {
  session.loggedIn = 1
  if (redirectPage) {
    // ruleid: ouroborosast.open-redirect-unvalidated-target
    return res.redirect(redirectPage)
  }
  return res.redirect('/admin')
}

app.get('/go', function (req, res) {
  // ruleid: ouroborosast.open-redirect-unvalidated-target
  return res.redirect(req.query.next)
})

app.post('/login', function (req, res) {
  const dest = req.body.redirectPage
  // ruleid: ouroborosast.open-redirect-unvalidated-target
  return res.redirect(dest)
})

const arrowHelper = (returnUrl, res) => {
  // ruleid: ouroborosast.open-redirect-unvalidated-target
  res.redirect(302, returnUrl)
}

app.get('/safe1', function (req, res) {
  // ok: ouroborosast.open-redirect-unvalidated-target
  return res.redirect('/admin')
})

function safeHelper(session, res) {
  session.loggedIn = 1
  const target = '/dashboard'
  // ok: ouroborosast.open-redirect-unvalidated-target
  return res.redirect(target)
}

app.get('/safe2', function (req, res) {
  // ok: ouroborosast.open-redirect-unvalidated-target
  return res.redirect('/search?q=' + encodeURIComponent(req.query.q))
})

function otherParam(count, res) {
  // ok: ouroborosast.open-redirect-unvalidated-target
  return res.redirect('/items')
}
