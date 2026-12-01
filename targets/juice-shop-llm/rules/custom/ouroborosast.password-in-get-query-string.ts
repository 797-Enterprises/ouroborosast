import { HttpClient } from '@angular/common/http'
import axios from 'axios'

class UserService {
  constructor (private readonly http: HttpClient, private readonly cache: Map<string, string>) {}
  hostServer = ''
  passwordResetUrl = '/rest/user/reset'
  showPassword = false

  changePassword (passwords: any) {
    // ruleid: ouroborosast.password-in-get-query-string
    return this.http.get(this.hostServer + '/rest/user/change-password?current=' + passwords.current + '&new=' + passwords.new + '&repeat=' + passwords.repeat)
  }

  templateLiteral (newPassword: string) {
    // ruleid: ouroborosast.password-in-get-query-string
    return this.http.get(`${this.hostServer}/rest/user/change?new=${newPassword}`)
  }

  viaVariable (password: string) {
    const url = this.hostServer + '/rest/user/login?password=' + password
    // ruleid: ouroborosast.password-in-get-query-string
    return this.http.get(url)
  }

  viaAxios (password: string) {
    // ruleid: ouroborosast.password-in-get-query-string
    return axios.get('/api/login?user=bob&password=' + password)
  }

  safePost (passwords: any) {
    // ok: ouroborosast.password-in-get-query-string
    return this.http.post(this.hostServer + '/rest/user/change-password', { current: passwords.current, new: passwords.new })
  }

  safeUrlConstant () {
    // ok: ouroborosast.password-in-get-query-string
    return this.http.get(this.passwordResetUrl)
  }

  safeFlag () {
    // ok: ouroborosast.password-in-get-query-string
    return this.http.get(this.hostServer + '/rest/ui?show=' + this.showPassword)
  }

  safePolicy (passwordPolicy: any) {
    // ok: ouroborosast.password-in-get-query-string
    return this.http.get(this.hostServer + '/rest/policy?min=' + passwordPolicy.minLength)
  }

  safeCache (password: string) {
    // ok: ouroborosast.password-in-get-query-string
    return this.cache.get(password)
  }

  safeSearchParams (params: URLSearchParams) {
    // ok: ouroborosast.password-in-get-query-string
    return params.get('password')
  }
}

function routes (router: any, handler: any) {
  const PASSWORD_RESET_PATH = '/password-reset'
  // ok: ouroborosast.password-in-get-query-string
  router.get(PASSWORD_RESET_PATH, handler)
}
