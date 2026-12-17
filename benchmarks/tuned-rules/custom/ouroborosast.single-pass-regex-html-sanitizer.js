const sanitizeLegacy = (input = '') =>
  // ruleid: ouroborosast.single-pass-regex-html-sanitizer
  input.replace(/<(?:\w+)\W+?[\w]/gi, '')

function stripTags (html) {
  // ruleid: ouroborosast.single-pass-regex-html-sanitizer
  return html.replace(/<[^>]*>/g, "")
}

function stripScript (html) {
  // ruleid: ouroborosast.single-pass-regex-html-sanitizer
  return html.replace(/<script>.*?<\/script>/gi, '')
}

function escapeHtml (s) {
  // ok: ouroborosast.single-pass-regex-html-sanitizer
  return s.replace(/</g, '&lt;')
}

function trimSpaces (s) {
  // ok: ouroborosast.single-pass-regex-html-sanitizer
  return s.replace(/\s+/g, '')
}

function lineBreaks (s) {
  // ok: ouroborosast.single-pass-regex-html-sanitizer
  return s.replace(/<br>/g, '\n')
}

const sanitizeHtmlSafe = require('sanitize-html')
// ok: ouroborosast.single-pass-regex-html-sanitizer
const clean = sanitizeHtmlSafe(userInput)
