import { Component } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'

@Component({ selector: 'app-demo', template: '' })
export class DemoComponent {
  searchValue: any
  captcha: any
  constructor (private sanitizer: DomSanitizer, private route: any, private feedbackService: any) {}

  filterTable () {
    let queryParam: string = this.route.snapshot.queryParams.q
    queryParam = queryParam.trim()
    // ruleid: ouroborosast.angular-bypass-security-trust-dynamic-value
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
  }

  findAllFeedbacks () {
    this.feedbackService.find().subscribe((feedbacks: any[]) => {
      for (const feedback of feedbacks) {
        // ruleid: ouroborosast.angular-bypass-security-trust-dynamic-value
        feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
      }
    })
  }

  trustProductDescription (tableData: any[]) {
    for (let i = 0; i < tableData.length; i++) {
      // ruleid: ouroborosast.angular-bypass-security-trust-dynamic-value
      tableData[i].description = this.sanitizer.bypassSecurityTrustHtml('<b>' + tableData[i].description + '</b>')
    }
  }

  loadFrame (url: string) {
    // ruleid: ouroborosast.angular-bypass-security-trust-dynamic-value
    return this.sanitizer.bypassSecurityTrustResourceUrl(url)
  }

  safeConstants () {
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    this.captcha = this.sanitizer.bypassSecurityTrustHtml('<b>static</b>')
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    return this.sanitizer.bypassSecurityTrustUrl('https://example.com/')
  }

  safeBinding (comment: string) {
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    this.searchValue = comment.trim()
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    return this.sanitizer.sanitize(1, comment)
  }
}
