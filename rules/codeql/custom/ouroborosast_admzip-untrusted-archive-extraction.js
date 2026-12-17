var express = require('express');
var AdmZip = require('adm-zip');
var app = express();

app.post('/import', function (req, res) {
  var importFile = req.files.importFile;
  // ruleid: ouroborosast/admzip-untrusted-archive-extraction
  var zip = AdmZip(importFile.data);
  zip.extractAllTo('/tmp/extracted_files', true);
  res.send('ok');
});

app.post('/import2', function (req, res) {
  // ruleid: ouroborosast/admzip-untrusted-archive-extraction
  var z = new AdmZip(req.body.archive);
  z.extractAllTo('/tmp/out', true);
  res.send('ok');
});

app.post('/safe1', function (req, res) {
  // ok: ouroborosast/admzip-untrusted-archive-extraction
  var z = new AdmZip('/opt/app/static-bundle.zip');
  z.extractAllTo('/tmp/static', true);
  res.send('ok');
});

app.post('/safe2', function (req, res) {
  // ok: ouroborosast/admzip-untrusted-archive-extraction
  var z = new AdmZip(req.files.importFile.data);
  var names = z.getEntries().map(function (e) { return e.entryName; });
  res.send(names.join(','));
});
