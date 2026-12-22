#!/usr/bin/env node
/*
 * Command-line version of redacted. Same rules and engine as the web page (js/*.js), streamed, so
 * files of any size work. No dependencies, no network: everything stays on this machine.
 * Run `redacted --help` for usage.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseArgs } = require('util');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

const USAGE = `Usage:
  redacted [options] [FILE]            redact FILE (or stdin) to stdout
  redacted restore -m MAPPING [FILE]   put the original values back

Redact options:
  -o, --output FILE      write to FILE instead of stdout
  -O, --auto-output      write next to the input: app.log -> app.redacted.log
  -p, --profile FILE     settings exported from the web page (Profile > Export)
  -m, --mapping FILE     also write the mapping (.json or .csv, by extension).
                         It contains the ORIGINAL values: keep it private.
  -t, --term VALUE[:TYPE]  always redact VALUE (case-insensitive); repeatable.
                         acme:ORG -> type ORG; to keep a colon, add a type: a:b:CUSTOM
  -a, --allow VALUE      never redact VALUE (* wildcards); repeatable
  -e, --enable ID        turn a detector on; repeatable (see --list-rules)
  -d, --disable ID       turn a detector off; repeatable
      --template T       placeholder format, default <{TYPE}_{N}>
      --no-propagate     don't redact other occurrences of detected values
                         (one pass: stdin is not copied to a temporary file)
      --no-short-hosts   don't redact web01 when web01.corp.local was found
      --list-rules       list the detectors and exit
  -j, --threads N        worker threads (default: CPU cores - 1, at most 4; 1 = none).
                         The output is the same for any N. Each thread needs memory
                         (roughly 300 MB per quarter million distinct values).
  -q, --quiet            no summary or progress on stderr
  -h, --help             show this help

Restore options:
  -m, --mapping FILE     mapping exported by redacted (.json or .csv)
  -o, --output FILE      write to FILE instead of stdout

Notes:
  With propagation on (the default), the input is read twice. Input from stdin is
  first copied to a private temporary file, which is deleted afterwards.
  Profiles, --term, --allow and the detector switches combine; flags win.

Exit status: 0 ok, 1 error, 2 bad usage.`;

// ------------------------------------------------------------------ engine
// The engine files are browser scripts that attach to `window.Redacted`; give them their own object.
// BEGIN ENGINE (scripts/build-cli.js puts the files themselves here)
const ENGINE_FILES = ['rules', 'redactor', 'render', 'stream'];
function loadEngine() {
  const ns = {};
  ns.window = ns;
  for (const f of ENGINE_FILES) {
    const file = path.join(__dirname, '..', 'js', f + '.js');
    new Function('window', 'self', fs.readFileSync(file, 'utf8'))(ns, ns);
  }
  return ns.Redacted;
}
const R = loadEngine();
// END ENGINE

// Window sizes, for tests only: REDACTED_WINDOW / REDACTED_OVERLAP (characters).
const SIZES = {};
if (process.env.REDACTED_WINDOW) SIZES.window = +process.env.REDACTED_WINDOW;
if (process.env.REDACTED_OVERLAP) SIZES.overlap = +process.env.REDACTED_OVERLAP;

class UsageError extends Error {}

function fail(msg, code) {
  process.stderr.write(`redacted: ${msg}\n`);
  process.exit(code);
}

// ------------------------------------------------------------------ options
// Same meaning as the web page's settings (see sanitize() in js/app.js).
function optionsFrom(profile, flags) {
  const p = profile || {};
  const enabled = Object.assign({}, p.enabled && typeof p.enabled === 'object' ? p.enabled : {});
  const ids = new Set(R.rules.map(r => r.id));
  for (const id of flags.enable) { if (!ids.has(id)) throw new UsageError(`unknown detector: ${id} (see --list-rules)`); enabled[id] = true; }
  for (const id of flags.disable) { if (!ids.has(id)) throw new UsageError(`unknown detector: ${id} (see --list-rules)`); enabled[id] = false; }
  const terms = (Array.isArray(p.terms) ? p.terms : []).filter(t => t && t.value)
    .map(t => ({ value: String(t.value), type: String(t.type || 'CUSTOM').toUpperCase() }));
  for (const t of flags.term) {
    // VALUE:TYPE when the part after the last colon is a type name (starts with a letter);
    // otherwise the whole string is the value (10.0.0.1:8080 stays one value).
    const m = /^(.+):([A-Za-z][A-Za-z0-9_]*)$/.exec(t);
    terms.push(m ? { value: m[1], type: m[2].toUpperCase() } : { value: t, type: 'CUSTOM' });
  }
  const allowlist = (Array.isArray(p.allowlist) ? p.allowlist.map(String) : R.DEFAULT_ALLOWLIST.slice()).concat(flags.allow);
  let template = typeof p.template === 'string' && p.template.includes('{N}') ? p.template : R.DEFAULT_TEMPLATE;
  if (flags.template !== undefined) {
    if (!flags.template.includes('{N}')) throw new UsageError('--template needs {N}, e.g. <{TYPE}_{N}>');
    template = flags.template;
  }
  return {
    rules: R.rules.filter(r => (r.id in enabled ? enabled[r.id] : r.enabled)),
    customRules: (Array.isArray(p.customRules) ? p.customRules : []).filter(c => c && c.pattern).map((c, i) => ({
      id: 'custom-' + i, name: String(c.name || c.pattern), pattern: String(c.pattern),
      type: String(c.type || 'CUSTOM').toUpperCase(), flags: String(c.flags || ''), enabled: c.enabled !== false,
    })),
    terms,
    allowlist,
    template,
    propagate: flags.propagate && p.propagate !== false,
    shortHosts: flags.shortHosts && p.shortHosts !== false,
  };
}

// ------------------------------------------------------------------ io helpers
function readChunks(file) {
  return fs.createReadStream(file, { encoding: 'utf8', highWaterMark: 1 << 20 });
}

function output(file) {
  if (!file) return { stream: process.stdout, close: () => Promise.resolve() };
  const stream = fs.createWriteStream(file);
  return { stream, close: () => new Promise((res, rej) => { stream.on('error', rej); stream.end(res); }) };
}

async function write(stream, text) {
  if (text && !stream.write(text)) await new Promise(r => stream.once('drain', r));
}

function sameFile(a, b) {
  try {
    const x = fs.statSync(a);
    const y = fs.statSync(b);
    return x.dev === y.dev && x.ino === y.ino;
  } catch (e) {
    return false;
  }
}

// Copies stdin to a private temporary file so it can be read twice.
async function spoolStdin() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redacted-'));
  const file = path.join(dir, 'stdin');
  const out = fs.createWriteStream(file, { mode: 0o600 });
  const cleanup = () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* gone */ } };
  process.on('exit', cleanup);
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { cleanup(); process.exit(130); });
  for await (const chunk of process.stdin) await write(out, chunk);
  await new Promise((res, rej) => { out.on('error', rej); out.end(res); });
  return { file, cleanup };
}

function progress(quiet, total) {
  if (quiet || !process.stderr.isTTY) return { tick() {}, done() {} };
  let last = 0;
  return {
    tick(label, bytes, t0) {
      const now = Date.now();
      if (now - last < 250) return;
      last = now;
      const mb = bytes / 1048576;
      const pct = total ? ` ${Math.min(100, Math.floor(bytes / total * 100))}%` : '';
      process.stderr.write(`\r${label}${pct}  ${mb.toFixed(0)} MB  ${(mb / Math.max(0.001, (now - t0) / 1000)).toFixed(1)} MB/s   `);
    },
    done() { process.stderr.write('\r\x1b[K'); },
  };
}

// ------------------------------------------------------------------ mapping files
// Same formats as the web page's Export JSON / Export CSV, written entry by entry.
async function writeMapping(file, s) {
  const out = fs.createWriteStream(file, { mode: 0o600 });
  const csv = /\.csv$/i.test(file);
  const q = v => '"' + String(v).replace(/"/g, '""') + '"';
  const n = s.mappingSize;
  await write(out, csv ? 'placeholder,type,original,count' : (n ? '{\n' : '{}'));
  for (let i = 0; i < n; i++) {
    const m = s.mapping(i);
    await write(out, csv
      ? `\r\n${[q(m.placeholder), q(m.type), q(m.value), m.count].join(',')}`
      : `  ${JSON.stringify(m.placeholder)}: ${JSON.stringify({ type: m.type, original: m.value, count: m.count }, null, 2).replace(/\n/g, '\n  ')}${i < n - 1 ? ',' : ''}\n`);
  }
  if (!csv && n) await write(out, '}');
  await new Promise((res, rej) => { out.on('error', rej); out.end(res); });
}

// ------------------------------------------------------------------ commands
async function redactCommand(args) {
  const { values: v, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      output: { type: 'string', short: 'o' },
      'auto-output': { type: 'boolean', short: 'O' },
      profile: { type: 'string', short: 'p' },
      mapping: { type: 'string', short: 'm' },
      term: { type: 'string', short: 't', multiple: true, default: [] },
      allow: { type: 'string', short: 'a', multiple: true, default: [] },
      enable: { type: 'string', short: 'e', multiple: true, default: [] },
      disable: { type: 'string', short: 'd', multiple: true, default: [] },
      template: { type: 'string' },
      'no-propagate': { type: 'boolean' },
      'no-short-hosts': { type: 'boolean' },
      'list-rules': { type: 'boolean' },
      threads: { type: 'string', short: 'j' },
      quiet: { type: 'boolean', short: 'q' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (v.help) { process.stdout.write(USAGE + '\n'); return; }
  if (v.threads !== undefined && !/^[1-9]\d*$/.test(v.threads)) throw new UsageError('--threads needs a number of 1 or more');
  if (v['list-rules']) {
    for (const r of R.rules) process.stdout.write(`${r.id.padEnd(16)} ${(r.enabled ? 'on ' : 'off')}  ${r.type.padEnd(11)} ${r.name}\n`);
    return;
  }
  if (positionals.length > 1) throw new UsageError('only one input file at a time');
  const input = positionals[0] && positionals[0] !== '-' ? positionals[0] : null;
  if (v['auto-output'] && v.output) throw new UsageError('use either -o or -O');
  if (v['auto-output'] && !input) throw new UsageError('-O needs an input file');
  const outFile = v['auto-output'] ? path.join(path.dirname(input), R.redactedFilename(path.basename(input))) : v.output;
  if (input && !fs.existsSync(input)) throw new Error(`${input}: no such file`);
  if (input && outFile && (path.resolve(input) === path.resolve(outFile) || sameFile(input, outFile))) throw new UsageError('output would overwrite the input');
  if (v.mapping && outFile && path.resolve(v.mapping) === path.resolve(outFile)) throw new UsageError('mapping and output are the same file');

  let profile = null;
  if (v.profile) {
    try { profile = JSON.parse(fs.readFileSync(v.profile, 'utf8')); } catch (e) { throw new Error(`${v.profile}: not a profile (${e.message})`); }
  }
  const opts = optionsFrom(profile, {
    enable: v.enable, disable: v.disable, term: v.term, allow: v.allow, template: v.template,
    propagate: !v['no-propagate'], shortHosts: !v['no-short-hosts'],
  });
  let source = input;
  let spool = null;
  if (!input && opts.propagate) { spool = await spoolStdin(); source = spool.file; } // read twice

  // Threads pay off once there are several windows to spread; a small file runs on this thread.
  const cores = typeof os.availableParallelism === 'function' ? os.availableParallelism() : os.cpus().length;
  // At most 4 by default: each worker holds its own copy of the remembered values (about
  // 300 MB for a quarter million), and laptops gain little past their physical cores.
  let threads = v.threads !== undefined ? +v.threads : Math.min(4, Math.max(1, cores - 1));
  if (v.threads === undefined && source && fs.statSync(source).size < 2 * (SIZES.window || R.stream.DEFAULTS.window)) threads = 1;
  const s = threads > 1 ? R.stream.coordinator(opts, SIZES) : R.stream.create(opts, SIZES);
  for (const e of s.errors) process.stderr.write(`redacted: warning: custom pattern ${e.ruleId} skipped: ${e.message}\n`);

  const total = source ? fs.statSync(source).size : 0;
  const bar = progress(v.quiet, total);
  const t0 = Date.now();
  const out = output(outFile);
  const chunks = () => (source ? readChunks(source) : process.stdin.setEncoding('utf8'));
  let reruns = 0;
  if (threads > 1) {
    const workers = pool(threads, { options: Object.assign({}, opts, { rules: undefined, ruleIds: opts.rules.map(r => r.id) }) });
    try {
      reruns = await redactParallel(s, workers, chunks, out, bar, threads * 2);
    } finally {
      workers.close();
    }
  } else {
    for (let p = 1; p <= s.passes; p++) {
      s.begin();
      const last = p === s.passes;
      const label = s.passes > 1 ? `pass ${p}/2` : 'redacting';
      const tp = Date.now();
      let bytes = 0;
      for await (const chunk of chunks()) {
        bytes += Buffer.byteLength(chunk);
        const o = s.write(chunk);
        if (last) await write(out.stream, o);
        bar.tick(label, bytes, tp);
      }
      const o = s.end();
      if (last) await write(out.stream, o);
    }
  }
  await out.close();
  bar.done();
  if (spool) spool.cleanup();
  if (v.mapping) await writeMapping(v.mapping, s);

  if (!v.quiet) {
    const n = Object.values(s.counts).reduce((a, b) => a + b, 0);
    const secs = (Date.now() - t0) / 1000;
    const size = total || 0;
    process.stderr.write(`redacted: ${n.toLocaleString('en')} redactions, ${s.mappingSize.toLocaleString('en')} unique values` +
      (size ? `, ${(size / 1048576).toFixed(1)} MB` : '') + ` in ${secs.toFixed(1)} s` +
      (threads > 1 ? ` (${threads} threads${reruns ? `, ${reruns} windows redone` : ''})` : '') +
      (outFile ? ` -> ${outFile}` : '') + (v.mapping ? `; mapping -> ${v.mapping} (contains the original values)` : '') + '\n');
  }
}

async function restoreCommand(args) {
  const { values: v, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      mapping: { type: 'string', short: 'm' },
      output: { type: 'string', short: 'o' },
      quiet: { type: 'boolean', short: 'q' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (v.help) { process.stdout.write(USAGE + '\n'); return; }
  if (!v.mapping) throw new UsageError('restore needs -m MAPPING');
  if (positionals.length > 1) throw new UsageError('only one input file at a time');
  const input = positionals[0] && positionals[0] !== '-' ? positionals[0] : null;
  if (input && v.output && (path.resolve(input) === path.resolve(v.output) || sameFile(input, v.output))) throw new UsageError('output would overwrite the input');
  let entries;
  try { entries = R.parseMapping(fs.readFileSync(v.mapping, 'utf8')); } catch (e) { throw new Error(`${v.mapping}: ${e.message}`); }

  // Placeholders never span lines, so restore whole lines and keep the unfinished one for later.
  const out = output(v.output);
  const restoreText = R.restorer(entries);
  let carry = '';
  let count = 0;
  const unresolved = new Set();
  const run = async text => {
    const r = restoreText(text);
    count += r.count;
    for (const u of r.unresolved) unresolved.add(u);
    await write(out.stream, r.text);
  };
  for await (const chunk of input ? readChunks(input) : process.stdin.setEncoding('utf8')) {
    const text = carry + chunk;
    const nl = text.lastIndexOf('\n');
    if (nl === -1) { carry = text; continue; }
    carry = text.slice(nl + 1);
    await run(text.slice(0, nl + 1));
  }
  if (carry) await run(carry);
  await out.close();
  if (!v.quiet) {
    let msg = `redacted: ${count.toLocaleString('en')} placeholders restored`;
    if (unresolved.size) msg += `; ${unresolved.size} not in this mapping: ${Array.from(unresolved).slice(0, 8).join(', ')}${unresolved.size > 8 ? ', …' : ''}`;
    process.stderr.write(msg + '\n');
  }
}

// ------------------------------------------------------------------ threads
// Windows are computed by workers in any order; the coordinator takes them back in order
// (see coordinator() in js/stream.js), so the output does not depend on the thread count.
async function redactParallel(c, workers, chunks, out, bar, inFlight) {
  let reruns = 0;
  for (let p = 1; p <= c.passes; p++) {
    c.begin();
    if (c.needsKnown()) await workers.broadcast({ cmd: 'known', entries: c.knownEntries() });
    const last = p === c.passes;
    const label = c.passes > 1 ? `pass ${p}/2` : 'redacting';
    const tp = Date.now();
    const queue = [];
    const dispatch = jobs => {
      for (const job of jobs) {
        const promise = workers.run(job);
        promise.catch(() => {}); // handled when its turn comes
        queue.push({ job, promise });
      }
    };
    const flush = async keep => {
      while (queue.length > keep) {
        const { job, promise } = queue.shift();
        let r = c.accept(job, await promise);
        if (r.rerun) {
          reruns++;
          r = c.accept(job, await workers.run(job, r.rerun), true);
        }
        if (last) await write(out.stream, r.output);
      }
    };
    let bytes = 0;
    for await (const chunk of chunks()) {
      bytes += Buffer.byteLength(chunk);
      dispatch(c.write(chunk));
      await flush(inFlight);
      bar.tick(label, bytes, tp);
    }
    dispatch(c.end());
    await flush(0);
  }
  return reruns;
}

function pool(n, data) {
  const pending = new Map();
  let nextId = 0;
  let dead = null; // a worker that crashed (e.g. out of memory) never answers: fail from then on
  const workers = [];
  for (let i = 0; i < n; i++) {
    const w = new Worker(__filename, { workerData: data });
    w.load = 0;
    w.on('message', m => {
      const p = pending.get(m.id);
      pending.delete(m.id);
      w.load--;
      if (m.error) p.reject(new Error(m.error));
      else p.resolve(m.result);
    });
    w.on('error', e => { dead = e; for (const p of pending.values()) p.reject(e); pending.clear(); });
    workers.push(w);
  }
  const send = (w, msg) => new Promise((resolve, reject) => {
    if (dead) { reject(dead); return; }
    const id = nextId++;
    pending.set(id, { resolve, reject });
    w.load++;
    w.postMessage(Object.assign({ id }, msg));
  });
  return {
    run(job, carry) {
      let w = workers[0];
      for (const x of workers) if (x.load < w.load) w = x;
      return send(w, { cmd: 'run', job, carry });
    },
    broadcast: msg => Promise.all(workers.map(w => send(w, msg))),
    close() { for (const w of workers) w.terminate(); },
  };
}

function workerMain() {
  const options = Object.assign({}, workerData.options);
  const ids = new Set(options.ruleIds);
  options.rules = R.rules.filter(r => ids.has(r.id));
  const ww = R.stream.windowWorker(options);
  parentPort.on('message', m => {
    try {
      if (m.cmd === 'known') {
        ww.setKnown(m.entries);
        parentPort.postMessage({ id: m.id, result: true });
      } else {
        const result = ww.run(m.job, m.carry);
        parentPort.postMessage({ id: m.id, result }, [result.spans.buffer]);
      }
    } catch (e) {
      parentPort.postMessage({ id: m.id, error: String((e && e.message) || e) });
    }
  });
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  if (cmd === 'restore') return restoreCommand(rest);
  return redactCommand(argv);
}

if (!isMainThread) {
  workerMain();
} else {
  process.stdout.on('error', e => { if (e.code === 'EPIPE') process.exit(0); throw e; });
  main(process.argv.slice(2)).catch(e => {
    if (e instanceof UsageError || (e.code && String(e.code).startsWith('ERR_PARSE_ARGS'))) fail(`${e.message}\nTry 'redacted --help'.`, 2);
    fail(e.message, 1);
  });
}
