var cfenv = require("cfenv");

// ruleid: ouroborosast/log-environment-exposure
console.log(JSON.stringify(cfenv.getAppEnv()));

// ruleid: ouroborosast/log-environment-exposure
console.log(process.env);

function dump() {
  // ruleid: ouroborosast/log-environment-exposure
  console.error("Env: " + JSON.stringify(process.env));
}

// ok: ouroborosast/log-environment-exposure
console.log(process.env.NODE_ENV);

// ok: ouroborosast/log-environment-exposure
console.log("server started");

// ok: ouroborosast/log-environment-exposure
console.log("port " + cfenv.getAppEnv().port);
