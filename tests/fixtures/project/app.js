const express = require('express');
const { exec } = require('child_process');

const app = express();

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
}

app.get('/hello', (req, res) => {
  res.send('<h1>' + escapeHtml(req.query.name) + '</h1>');
});

app.get('/raw', (req, res) => {
  res.send('<h1>' + req.query.name + '</h1>');
});

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(String(out)));
});

module.exports = app;
module.exports.escapeHtml = escapeHtml;
