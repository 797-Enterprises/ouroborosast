class FeedbackComponent {
  sanitizer: any
  feedbackService: any
  caption: any
  banner: any
  user: any

  loadFeedback () {
    this.feedbackService.find().subscribe((feedbacks: any) => {
      for (const feedback of feedbacks) {
        // ruleid: ouroborosast/angular-sanitizer-bypass-dynamic-value
        feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
      }
    })
  }

  showEmail (user: any) {
    // ruleid: ouroborosast/angular-sanitizer-bypass-dynamic-value
    this.user = this.sanitizer.bypassSecurityTrustHtml(`<span>${user.email}</span>`)
  }

  showStatic () {
    // ok: ouroborosast/angular-sanitizer-bypass-dynamic-value
    this.banner = this.sanitizer.bypassSecurityTrustHtml('<b>Welcome</b>')
  }

  showSafe (value: string) {
    // ok: ouroborosast/angular-sanitizer-bypass-dynamic-value
    this.caption = this.sanitizer.sanitize(1, value)
  }
}
