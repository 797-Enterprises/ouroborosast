const express = require('express')
const client = require('prom-client')
const register = client.register
const app = express()

app.get('/metrics', (req, res) => {
  res.set('Content-Type', register.contentType)
  // ruleid: ouroborosast.prometheus-metrics-exposed-in-response
  res.end(register.metrics())
})

app.get('/metrics2', async (req, res) => {
  // ruleid: ouroborosast.prometheus-metrics-exposed-in-response
  res.send(await client.register.metrics())
})

app.get('/health', (req, res) => {
  // ok: ouroborosast.prometheus-metrics-exposed-in-response
  res.end(JSON.stringify({ status: 'up' }))
})

app.get('/cache-stats', (req, res) => {
  const cache = getCache()
  // ok: ouroborosast.prometheus-metrics-exposed-in-response
  res.send(cache.metrics())
})

function collect () {
  // ok: ouroborosast.prometheus-metrics-exposed-in-response
  const snapshot = register.metrics()
  return snapshot
}
