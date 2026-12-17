function oauthLogin(profile, userService) {
  const password = btoa(profile.email.split('').reverse().join(''))
  // ruleid: ouroborosast/predictable-derived-password
  userService.save({ email: profile.email, password: password, passwordRepeat: password })
}

function createAccount(user, db) {
  const derived = Buffer.from(user.username.toLowerCase()).toString('base64')
  // ruleid: ouroborosast/predictable-derived-password
  db.create({ name: user.username, password: derived })
}

const crypto = require('crypto')

function safeRandom(profile, userService) {
  // ok: ouroborosast/predictable-derived-password
  userService.save({ email: profile.email, password: crypto.randomBytes(32).toString('hex') })
}

function safeFormPassword(form, userService) {
  // ok: ouroborosast/predictable-derived-password
  userService.save({ email: form.email, password: form.password })
}
