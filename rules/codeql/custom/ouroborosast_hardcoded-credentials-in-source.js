var session = require('express-session');
var mysql = require('mysql');

var app = require('express')();

app.use(session({
  // ruleid: ouroborosast/hardcoded-credentials-in-source
  secret: 'keyboard cat',
  name: 'connect.sid'
}));

// ruleid: ouroborosast/hardcoded-credentials-in-source
var token = 'SECRET_TOKEN_f8ed84e8f41e4146403dd4a6bbcea5e418d23a9';

const users = [
  // ruleid: ouroborosast/hardcoded-credentials-in-source
  { name: 'user', password: 'pwd' },
  // ok: ouroborosast/hardcoded-credentials-in-source
  { name: 'admin', password: Math.random().toString(32), canDelete: true }
];

var conn = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  // ruleid: ouroborosast/hardcoded-credentials-in-source
  password: 'rootpass'
});

// ok: ouroborosast/hardcoded-credentials-in-source
app.use(session({ secret: process.env.SESSION_SECRET }));

// ok: ouroborosast/hardcoded-credentials-in-source
var safeConn = mysql.createConnection({ host: 'db', user: process.env.DB_USER, password: process.env.DB_PASS });

// ok: ouroborosast/hardcoded-credentials-in-source
const ACCESS_TOKEN = 'access_token';

// ok: ouroborosast/hardcoded-credentials-in-source
const csrfToken = 'X-CSRF-Token';

// ok: ouroborosast/hardcoded-credentials-in-source
var loginForm = { name: 'login', password: 'Enter your password' };

// ok: ouroborosast/hardcoded-credentials-in-source
var envToken = process.env.API_TOKEN;
