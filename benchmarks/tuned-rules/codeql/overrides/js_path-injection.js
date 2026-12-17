const fs = require('fs')
const express = require('express')
const app = express()

app.post('/a', (req, res) => {
  const url = req.body.imageUrl
  const ext = ['jpg', 'png'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
  // ok: js/path-injection
  fs.createWriteStream(`images/${ext}`)
})

app.post('/b', (req, res) => {
  const url = req.body.imageUrl
  const other = req.body.other
  const ext = ['jpg', 'png'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? other.split('.').slice(-1)[0].toLowerCase() : 'jpg'
  // ruleid: js/path-injection
  fs.createWriteStream(`images/${ext}`)
})

app.post('/c', (req, res) => {
  const name = req.body.name
  // ruleid: js/path-injection
  fs.createWriteStream(`images/${name}`)
})
