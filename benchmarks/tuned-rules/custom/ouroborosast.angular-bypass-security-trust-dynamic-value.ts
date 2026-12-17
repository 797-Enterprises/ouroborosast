class Demo {
  constructor (private sanitizer: any, private route: any, private feedbackService: any) {}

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

  trustUrl (url: string) {
    // ruleid: ouroborosast.angular-bypass-security-trust-dynamic-value
    return this.sanitizer.bypassSecurityTrustResourceUrl(url)
  }

  safeStatic () {
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    this.icon = this.sanitizer.bypassSecurityTrustHtml('<svg width="1" height="1"></svg>')
  }

  safePlain (comment: string) {
    // ok: ouroborosast.angular-bypass-security-trust-dynamic-value
    this.text = this.sanitizer.sanitize(1, comment)
  }
}
