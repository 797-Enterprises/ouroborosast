const { exec } = require('child_process');
function a(req) {
  // ruleid: ouroborosast.express-command-injection
  exec('ls ' + req.query.dir);
}
function b(req) {
  // ruleid: ouroborosast.express-command-injection
  exec(`cat ${req.body.file}`);
}
function c() {
  // ok: ouroborosast.express-command-injection
  exec('ls /tmp');
}
