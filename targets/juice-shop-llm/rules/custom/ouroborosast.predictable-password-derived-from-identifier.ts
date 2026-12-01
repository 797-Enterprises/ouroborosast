declare const btoa: (s: string) => string
declare const crypto: any

class OAuthLike {
  userService: any
  email: string = ''
  passwordControl: any

  onProfile (profile: any) {
    const password = btoa(profile.email.split('').reverse().join(''))
    // ruleid: ouroborosast.predictable-password-derived-from-identifier
    this.userService.save({ email: profile.email, password: password, passwordRepeat: password })
  }

  login (profile: any) {
    // ruleid: ouroborosast.predictable-password-derived-from-identifier
    this.userService.login({ email: profile.email, password: btoa(profile.email.split('').reverse().join('')), oauth: true })
  }

  loginByUsername (user: any) {
    // ruleid: ouroborosast.predictable-password-derived-from-identifier
    this.userService.login({ username: user.username, password: user.username + '123' })
  }

  loginThis () {
    // ruleid: ouroborosast.predictable-password-derived-from-identifier
    this.userService.login({ email: this.email, password: btoa(this.email) })
  }

  safeForm (profile: any) {
    // ok: ouroborosast.predictable-password-derived-from-identifier
    this.userService.login({ email: profile.email, password: this.passwordControl.value })
  }

  safeRandom (profile: any) {
    const pw = crypto.randomUUID()
    // ok: ouroborosast.predictable-password-derived-from-identifier
    this.userService.save({ email: profile.email, password: pw, passwordRepeat: pw })
  }

  safeUserField (user: any) {
    // ok: ouroborosast.predictable-password-derived-from-identifier
    this.userService.login({ email: user.email, password: user.password })
  }
}
