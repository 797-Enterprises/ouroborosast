function handler(req, res) {
  // ruleid: naive-res-send
  res.send("<b>" + req.params.id + "</b>");
  // ok: naive-res-send
  res.send("<b>" + escapeHtml(req.params.id) + "</b>");
}
