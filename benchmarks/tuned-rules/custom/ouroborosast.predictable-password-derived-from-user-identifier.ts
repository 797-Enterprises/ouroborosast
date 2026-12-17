function a(profile: any, userService: any) {
  const password = btoa(profile.email.split('').reverse().join(''))
  // ruleid: ouroborosast.predictable-password-derived-from-user-identifier
  userService.save({ email: profile.email, password: password, passwordRepeat: password })
}

function b(profile: any, userService: any) {
  // ruleid: ouroborosast.predictable-password-derived-from-user-identifier
  userService.login({ email: profile.email, password: btoa(profile.email.split('').reverse().join('')), oauth: true })
}

function c(user: any, svc: any) {
  const pw = Buffer.from(user.email).toString('base64')
  // ruleid: ouroborosast.predictable-password-derived-from-user-identifier
  svc.register({ email: user.email, password: pw })
}

function d(profile: any, userService: any, crypto: any) {
  const password = crypto.randomUUID()
  // ok: ouroborosast.predictable-password-derived-from-user-identifier
  userService.save({ email: profile.email, password: password })
}

function e(form: any, userService: any) {
  // ok: ouroborosast.predictable-password-derived-from-user-identifier
  userService.login({ email: form.email, password: form.password })
}
