function handler(req, res) {
  // ruleid: naive-res-send
  res.send("<p>" + req.body.comment + "</p>");
  // ok: naive-res-send
  res.send("static");
}
