const vm = require('vm')
const safeEval = require('notevil')

// Vulnerable: request body flows into vm context that evaluates it with notevil
module.exports = function b2bOrder () {
  return ({ body }, res, next) => {
    const orderLinesData = body.orderLinesData || ''
    const sandbox = { safeEval, orderLinesData }
    vm.createContext(sandbox)
    // ruleid: ouroborosast.user-input-evaluated-in-js-sandbox
    vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
    res.json({ cid: body.cid })
  }
}

// Vulnerable: direct code string from request
function runCode (req, res) {
  // ruleid: ouroborosast.user-input-evaluated-in-js-sandbox
  const out = vm.runInNewContext(req.body.code, {})
  res.send(String(out))
}

// Vulnerable: notevil called directly with request query
function evalExpr (req, res) {
  // ruleid: ouroborosast.user-input-evaluated-in-js-sandbox
  const result = safeEval(req.query.expr)
  res.json({ result })
}

// Vulnerable: tainted value in sandbox of runInNewContext
function calc (req, res) {
  const expr = req.params.expr
  // ruleid: ouroborosast.user-input-evaluated-in-js-sandbox
  const out = vm.runInNewContext('safeEval(expr)', { safeEval, expr })
  res.json({ out })
}

// Safe: constant code and constant context
function safeConst (req, res) {
  const out = vm.runInNewContext('1 + 1', {})
  // ok: ouroborosast.user-input-evaluated-in-js-sandbox
  res.json({ out, cid: req.body.cid })
}

// Safe: request value sanitized to a number before entering the sandbox
function safeNumber (req, res) {
  const n = parseInt(req.query.n, 10)
  // ok: ouroborosast.user-input-evaluated-in-js-sandbox
  const out = vm.runInNewContext('x * 2', { x: n })
  res.json({ out })
}

// Safe: notevil on a constant expression
function safeNotevil (req, res) {
  // ok: ouroborosast.user-input-evaluated-in-js-sandbox
  const result = safeEval('1 + 2')
  res.json({ result, id: req.body.id })
}

// Safe: destructured body used only for response, never evaluated
const handler = ({ body }, res) => {
  const sandbox = { safeEval, orderLinesData: 'constant' }
  // ok: ouroborosast.user-input-evaluated-in-js-sandbox
  vm.runInContext('safeEval(orderLinesData)', vm.createContext(sandbox))
  res.json({ cid: body.cid })
}
