const redirectAllowlist = new Set([
  'https://github.com/bkimminich/juice-shop',
  'http://leanpub.com/juice-shop'
])

// vulnerable: for-of with includes
exports.isRedirectAllowed = url => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    // ruleid: ouroborosast.open-redirect-allowlist-substring-match
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}

// vulnerable: some() with includes
function isAllowed (target) {
  const allowedHosts = ['https://example.com/a', 'https://example.org/b']
  // ruleid: ouroborosast.open-redirect-allowlist-substring-match
  return allowedHosts.some((h) => target.includes(h))
}

// vulnerable: indexOf variant
function isTrusted (target, trustedUrls) {
  for (const t of trustedUrls) {
    // ruleid: ouroborosast.open-redirect-allowlist-substring-match
    if (target.indexOf(t) !== -1) {
      return true
    }
  }
  return false
}

// safe: exact match against the set
function isAllowedExact (url) {
  // ok: ouroborosast.open-redirect-allowlist-substring-match
  return redirectAllowlist.has(url)
}

// safe: exact equality in loop
function isAllowedLoop (url) {
  for (const allowedUrl of redirectAllowlist) {
    // ok: ouroborosast.open-redirect-allowlist-substring-match
    if (url === allowedUrl) return true
  }
  return false
}

// safe: parsed origin comparison
function isAllowedOrigin (url, allowedOrigins) {
  const u = new URL(url)
  // ok: ouroborosast.open-redirect-allowlist-substring-match
  return allowedOrigins.includes(u.origin)
}

// safe: unrelated includes on non-allowlist collection
function hasTag (text, tags) {
  for (const tag of tags) {
    // ok: ouroborosast.open-redirect-allowlist-substring-match
    if (text.includes(tag)) return true
  }
  return false
}
