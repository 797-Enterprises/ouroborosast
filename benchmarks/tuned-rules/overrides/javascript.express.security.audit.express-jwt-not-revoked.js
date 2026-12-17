var jwt = require('express-jwt');
var blacklist = require('express-jwt-blacklist');

// ruleid: express-jwt-not-revoked
app.get('/ok-protected', jwt({ secret: process.env.SECRET }), function(req, res) {
    if (!req.user.admin) return res.sendStatus(401);
    res.sendStatus(200);
});

// ruleid: express-jwt-not-revoked
exports.isAuthorized = () => jwt({ secret: this.publicKey })

// ruleid: express-jwt-not-revoked
exports.mixed = () => jwt({ secret: process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex') })

// ruleid: express-jwt-not-revoked
exports.mixed2 = () => jwt({ secret: cfg.secret ? cfg.secret : crypto.randomUUID() })

// ok: express-jwt-not-revoked
exports.denyAll = () => jwt({ secret: '' + Math.random() })

// ok: express-jwt-not-revoked
exports.denyAll2 = () => jwt({ secret: crypto.randomBytes(32).toString('hex') })

// ok: express-jwt-not-revoked
app.get('/ok-protected', jwt({ secret: process.env.SECRET, isRevoked: blacklist.isRevoked }), function(req, res) {
    res.sendStatus(200);
});
