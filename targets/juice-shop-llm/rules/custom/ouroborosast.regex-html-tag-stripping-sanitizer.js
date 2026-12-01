const sanitizeHtml = require('sanitize-html')

// vulnerable: single-pass regex tag stripping
// ruleid: ouroborosast.regex-html-tag-stripping-sanitizer
exports.sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')

function stripTags (userInput) {
  // ruleid: ouroborosast.regex-html-tag-stripping-sanitizer
  return userInput.replace(/<[^>]*>/g, '')
}

function stripScript (comment) {
  // ruleid: ouroborosast.regex-html-tag-stripping-sanitizer
  return comment.replaceAll(/<script.*?>.*?<\/script>/gi, "")
}

// safe: encoding instead of stripping
function encode (s) {
  // ok: ouroborosast.regex-html-tag-stripping-sanitizer
  return s.replace(/</g, '&lt;')
}

// safe: unrelated regex replacement
function trimSpaces (s) {
  // ok: ouroborosast.regex-html-tag-stripping-sanitizer
  return s.replace(/\s+/g, '')
}

// safe: maintained sanitizer library
function clean (html) {
  // ok: ouroborosast.regex-html-tag-stripping-sanitizer
  return sanitizeHtml(html)
}
