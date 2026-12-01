declare const userService: any
declare const crypto: any
declare const profile: any
declare const form: any

function registerVulnerable(profile: any) {
  const password = btoa(profile.email.split('').reverse().join(''))
  // ruleid: ouroborosast.password-derived-from-user-identifier
  return userService.save({ email: profile.email, password: password, passwordRepeat: password })
}

function loginVulnerable(profile: any) {
  // ruleid: ouroborosast.password-derived-from-user-identifier
  return userService.login({ email: profile.email, password: btoa(profile.email.split('').reverse().join('')), oauth: true })
}

function assignVulnerable(user: any, profile: any) {
  // ruleid: ouroborosast.password-derived-from-user-identifier
  user.password = Buffer.from(profile.email).toString('base64')
}

function registerSafeRandom(profile: any) {
  const pw = crypto.randomBytes(32).toString('hex')
  // ok: ouroborosast.password-derived-from-user-identifier
  return userService.save({ email: profile.email, password: pw, passwordRepeat: pw })
}

function registerSafeForm(form: any) {
  // ok: ouroborosast.password-derived-from-user-identifier
  return userService.save({ email: form.email, password: form.password, passwordRepeat: form.passwordRepeat })
}
