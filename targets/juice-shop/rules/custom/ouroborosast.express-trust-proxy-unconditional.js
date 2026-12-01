const express = require('express')
const app = express()

// ruleid: ouroborosast.express-trust-proxy-unconditional
app.enable('trust proxy')

const app2 = express()
// ruleid: ouroborosast.express-trust-proxy-unconditional
app2.set('trust proxy', true)

const app3 = express()
// ok: ouroborosast.express-trust-proxy-unconditional
app3.set('trust proxy', 1)

const app4 = express()
// ok: ouroborosast.express-trust-proxy-unconditional
app4.set('trust proxy', 'loopback')

const app5 = express()
// ok: ouroborosast.express-trust-proxy-unconditional
app5.disable('trust proxy')

const app6 = express()
// ok: ouroborosast.express-trust-proxy-unconditional
app6.set('trust proxy', false)
