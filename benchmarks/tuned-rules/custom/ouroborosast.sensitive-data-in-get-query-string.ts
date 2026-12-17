import { HttpClient } from '@angular/common/http'

export class UserService {
  hostServer = ''
  constructor (private readonly http: HttpClient) {}

  bad1 (passwords: any) {
    // ruleid: ouroborosast.sensitive-data-in-get-query-string
    return this.http.get(this.hostServer + '/rest/user/change-password?current=' + passwords.current + '&new=' +
      passwords.new + '&repeat=' + passwords.repeat)
  }

  bad2 (pw: string) {
    // ruleid: ouroborosast.sensitive-data-in-get-query-string
    return this.http.get('/api/login?user=bob&password=' + pw)
  }

  bad3 (token: string) {
    // ruleid: ouroborosast.sensitive-data-in-get-query-string
    return this.http.get('https://example.com/userinfo?alt=json&access_token=' + token)
  }

  ok1 (passwords: any) {
    // ok: ouroborosast.sensitive-data-in-get-query-string
    return this.http.post(this.hostServer + '/rest/user/change-password', passwords)
  }

  ok2 () {
    // ok: ouroborosast.sensitive-data-in-get-query-string
    return this.http.get(this.hostServer + '/rest/user/whoami')
  }

  ok3 (id: string) {
    // ok: ouroborosast.sensitive-data-in-get-query-string
    return this.http.get(this.hostServer + '/api/products?id=' + id)
  }
}
