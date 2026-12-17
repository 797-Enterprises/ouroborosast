const express = require('express')
const models = require('./models')
const db = require('./mongodb')
const app = express()

app.get('/recycles/:id', (req, res) => {
  models.Recycle.findAll({
    where: {
      // ruleid: ouroborosast/nosql-operator-injection
      id: JSON.parse(req.params.id)
    }
  }).then((r) => res.send(r))
})

app.get('/reviews/:id', (req, res) => {
  const id = req.params.id
  // ruleid: ouroborosast/nosql-operator-injection
  db.reviews.find({ $where: 'this.product == ' + id }).then((r) => res.json(r))
})

app.get('/track/:id', (req, res) => {
  const id = req.params.id
  // ruleid: ouroborosast/nosql-operator-injection
  db.orders.find({ $where: `this.orderId === '${id}'` }).then((o) => res.json(o))
})

app.get('/safe1/:id', (req, res) => {
  const id = Number(req.params.id)
  // ok: ouroborosast/nosql-operator-injection
  db.reviews.find({ $where: 'this.product == ' + id }).then((r) => res.json(r))
})

app.get('/safe2/:id', (req, res) => {
  models.Recycle.findAll({
    where: {
      // ok: ouroborosast/nosql-operator-injection
      id: req.params.id
    }
  }).then((r) => res.send(r))
})

app.get('/safe3', (req, res) => {
  models.Recycle.findAll({
    where: {
      // ok: ouroborosast/nosql-operator-injection
      id: JSON.parse('1')
    }
  }).then((r) => res.send(r))
})

app.get('/safe4', (req, res) => {
  // ok: ouroborosast/nosql-operator-injection
  db.reviews.find({ $where: 'this.product == 1' }).then((r) => res.json(r))
})
