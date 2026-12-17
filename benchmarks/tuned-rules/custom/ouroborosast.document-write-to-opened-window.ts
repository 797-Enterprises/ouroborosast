declare const data: any
declare function escapeHtml(s: string): string

function vulnerable1 (userData: string) {
  // ruleid: ouroborosast.document-write-to-opened-window
  window.open('', '_blank', 'width=500')!.document.write(userData)
}

function vulnerable2 () {
  // ruleid: ouroborosast.document-write-to-opened-window
  window.open('', '_blank').document.write(data.userData)
}

function vulnerable3 (name: string) {
  // ruleid: ouroborosast.document-write-to-opened-window
  window.open('')!.document.write('<h1>' + name + '</h1>')
}

function safe1 () {
  // ok: ouroborosast.document-write-to-opened-window
  window.open('', '_blank')!.document.write('<p>Export complete</p>')
}

function safe2 (userData: string) {
  // ok: ouroborosast.document-write-to-opened-window
  console.log(userData)
}

function safe3 (userData: string) {
  const el = document.createElement('div')
  // ok: ouroborosast.document-write-to-opened-window
  el.textContent = userData
}
