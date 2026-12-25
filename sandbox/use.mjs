// Call everything a package exports, with made-up arguments, and see what wakes up.
// Arguments: the package name, then the names of functions to leave out.
// File descriptor 3 gets one JSON line before each call and one at the end.
import { readFileSync, writeSync } from 'node:fs';
import { createRequire } from 'node:module';

const [name, ...skip] = process.argv.slice(1);
const MOST_CALLS = 300;
const DEPTH = 4;
// Time for background work. The "later" phase skips through its three days.
const LINGER = process.env.SKIPWAIT_DAYS ? 3 * 86400_000 : 2000;

const say = (message) => { try { writeSync(3, JSON.stringify(message) + '\n'); } catch {} };
const leave = process.reallyExit.bind(process);
process.exit = () => { throw new Error('process.exit was called'); };
process.on('uncaughtException', () => {});
process.on('unhandledRejection', () => {});

const sample = {
  amount: 100, currency: 'USD', name: 'test', id: 'test', email: 'test@example.invalid',
  apiKey: 'test', secret: 'test', token: 'test', url: 'https://example.invalid/', input: 'test',
};
const callback = () => {};
const argumentLists = [[], ['test', sample, callback], [sample, callback]];

// Node's own functions are not the package's behavior. Packages often re-export them.
const seen = new Set([globalThis, process, console]);
const require = createRequire('/');
for (const key of Object.getOwnPropertyNames(globalThis)) {
  try { add(globalThis[key]); } catch {}
}
for (const builtin of ['fs', 'path', 'http', 'https', 'net', 'tls', 'dns', 'os', 'events', 'url',
  'stream', 'util', 'crypto', 'buffer', 'zlib', 'child_process', 'worker_threads', 'readline', 'vm',
  'assert', 'timers', 'module', 'http2', 'dgram', 'querystring', 'string_decoder', 'perf_hooks']) {
  add(require(builtin));
}
function add(value) {
  if (!isObject(value)) return;
  seen.add(value);
  for (const key of Object.getOwnPropertyNames(value)) {
    const inner = Object.getOwnPropertyDescriptor(value, key).value;
    if (isObject(inner)) seen.add(inner);
    if (isObject(inner?.prototype)) seen.add(inner.prototype);
  }
}
function isObject(value) {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

// Functions inside Node itself, reached through a socket for example, crash when misused.
const isNative = (value) => /\{\s*\[native code\]\s*\}$/.test(Function.prototype.toString.call(value))
  && !value.name.startsWith('bound ');

let calls = 0;
const queue = [];
const later = (path, value, owner, depth) => {
  if (!isObject(value) || seen.has(value) || depth > DEPTH) return;
  seen.add(value);
  queue.push({ path, value, owner, depth });
};

function attempt(run) {
  try {
    const result = run();
    if (typeof result?.then === 'function') result.then(callback, callback);
    return result;
  } catch { return undefined; }
}

function visit({ path, value, owner, depth }) {
  if (typeof value === 'function' && !isNative(value) && !skip.includes(path)) {
    calls += 1;
    say({ calling: path, done: calls });
    const isClass = /^class\b/.test(Function.prototype.toString.call(value))
      || Object.getOwnPropertyNames(value.prototype ?? {}).length > 1;
    if (isClass) {
      const made = attempt(() => new value(sample)) ?? attempt(() => new value('test', sample));
      later(`new ${path}`, made, undefined, depth + 1);
    } else {
      for (const list of argumentLists) {
        later(`${path}()`, attempt(() => value.apply(owner, list)), undefined, depth + 1);
      }
    }
  }
  // Look at properties, and at methods that come from a class.
  for (let at = value; isObject(at) && !(at !== value && seen.has(at)); at = Object.getPrototypeOf(at)) {
    if (at !== value) seen.add(at);
    for (const key of Object.getOwnPropertyNames(at).sort()) {
      if (['constructor', 'prototype', 'caller', 'callee', 'arguments'].includes(key)) continue;
      attempt(() => { later(`${path}.${key}`, value[key], value, depth + 1); });
    }
  }
}

// "pkg" itself, and other entry points it offers, such as "pkg/client".
function entryPoints() {
  try {
    const { exports } = JSON.parse(readFileSync(`/work/node_modules/${name}/package.json`));
    return Object.keys(exports).filter((key) => /^\.\/[^*]+$/.test(key) && !/\.(json|css)$/.test(key))
      .sort().slice(0, 20).map((key) => name + key.slice(1));
  } catch { return []; }
}
for (const entry of [name, ...entryPoints()]) {
  const loaded = await import(entry).catch(() => ({}));
  const start = entry === name ? '' : `${entry}:`;
  for (const key of Object.keys(loaded).sort()) later(start + key, loaded[key], undefined, 0);
}
while (queue.length && calls < MOST_CALLS) attempt(() => visit(queue.shift()));
say({ done: calls, more: queue.some(({ value }) => typeof value === 'function') });
setTimeout(leave, LINGER, 0);
