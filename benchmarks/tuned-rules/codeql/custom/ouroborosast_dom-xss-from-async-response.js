function exportData(http, win) {
  http.post('/export').subscribe((data) => {
    const userData = data.userData
    // ruleid: ouroborosast/dom-xss-from-async-response
    win.document.write(userData)
  })
}

function showProfile(http, el) {
  http.get('/profile').subscribe(function (resp) {
    // ruleid: ouroborosast/dom-xss-from-async-response
    el.innerHTML = resp.bio
  })
}

function showViaPromise(client) {
  client.fetchThing().then((result) => {
    // ruleid: ouroborosast/dom-xss-from-async-response
    document.write(result.html)
  })
}

function safeSanitised(http, el) {
  http.get('/profile').subscribe((resp) => {
    // ok: ouroborosast/dom-xss-from-async-response
    el.innerHTML = DOMPurify.sanitize(resp.bio)
  })
}

function safeTextContent(http, el) {
  http.get('/profile').subscribe((resp) => {
    // ok: ouroborosast/dom-xss-from-async-response
    el.textContent = resp.bio
  })
}

function safeConstant(win) {
  // ok: ouroborosast/dom-xss-from-async-response
  win.document.write('<p>done</p>')
}
