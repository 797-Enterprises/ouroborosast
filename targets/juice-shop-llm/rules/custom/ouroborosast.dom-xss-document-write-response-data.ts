// @ts-nocheck
class DataExportComponent {
  userData: string

  save () {
    this.dataSubjectService.dataExport(this.dataRequest).subscribe((data: any) => {
      this.userData = data.userData
      // ruleid: ouroborosast.dom-xss-document-write-response-data
      window.open('', '_blank', 'width=500')!.document.write(this.userData)
    })
  }

  direct () {
    this.http.get('/api/export').subscribe((data: any) => {
      // ruleid: ouroborosast.dom-xss-document-write-response-data
      window.open('', '_blank').document.write(data.userData)
    })
  }

  viaVariable () {
    fetch('/api/export').then((res) => {
      const win = window.open('', '_blank')
      const html = res.body
      // ruleid: ouroborosast.dom-xss-document-write-response-data
      win.document.write(html)
    })
  }

  safeSanitized () {
    this.http.get('/api/export').subscribe((data: any) => {
      // ok: ouroborosast.dom-xss-document-write-response-data
      window.open('', '_blank').document.write(DOMPurify.sanitize(data.userData))
    })
  }

  safeEscaped () {
    this.http.get('/api/export').subscribe((data: any) => {
      // ok: ouroborosast.dom-xss-document-write-response-data
      window.open('', '_blank').document.write(escapeHtml(data.userData))
    })
  }

  safeLiteral () {
    this.http.get('/api/export').subscribe((data: any) => {
      const win = window.open('', '_blank')
      // ok: ouroborosast.dom-xss-document-write-response-data
      win.document.write('<p>Export complete</p>')
    })
  }

  safeConstant () {
    const template = '<html><body>static</body></html>'
    // ok: ouroborosast.dom-xss-document-write-response-data
    window.open('', '_blank').document.write(template)
  }
}
