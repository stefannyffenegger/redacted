// CLI tests: node --test tests/cli.test.js   (or npm test; Node 18.3+, no dependencies)
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'redacted.js');
const SAMPLES = path.join(__dirname, '..', 'samples');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'redacted-test-'));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

// The engine as the page loads it, to compare against.
const ns = {};
ns.window = ns;
for (const f of ['rules', 'redactor', 'render', 'stream']) new Function('window', 'self', fs.readFileSync(path.join(__dirname, '..', 'js', f + '.js'), 'utf8'))(ns, ns);
const R = ns.Redacted;

const run = (args, input) => spawnSync(process.execPath, [BIN, ...args], { input, encoding: 'utf8', maxBuffer: 1 << 28 });
const sample = name => fs.readFileSync(path.join(SAMPLES, name), 'utf8');
const file = (name, content) => { const p = path.join(tmp, name); fs.writeFileSync(p, content); return p; };

test('stdin to stdout equals redact()', () => {
  for (const name of fs.readdirSync(SAMPLES)) {
    const text = sample(name);
    const r = run(['-q'], text);
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(r.stdout, R.redact(text).text, name);
    assert.strictEqual(r.stderr, '');
  }
});

test('file input, -o and -O', () => {
  const text = sample('app.log');
  const input = file('app.log', text);
  const out = path.join(tmp, 'out.log');
  let r = run([input, '-o', out]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.stdout, '');
  assert.strictEqual(fs.readFileSync(out, 'utf8'), R.redact(text).text);
  assert.match(r.stderr, /redactions, \d+ unique values/);
  r = run(['-O', '-q', input]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(fs.readFileSync(path.join(tmp, 'app.redacted.log'), 'utf8'), R.redact(text).text);
});

test('options map to the engine options', () => {
  const text = 'acme web01.corp.local web01 10.0.0.1 version 1.2.3.4 ticket JIRA-12\n';
  const cases = [
    [['--no-propagate'], { propagate: false }],
    [['--no-short-hosts'], { shortHosts: false }],
    [['--template', '[{TYPE}-{N}]'], { template: '[{TYPE}-{N}]' }],
    [['-t', 'acme:ORG'], { terms: [{ value: 'acme', type: 'ORG' }] }],
    [['-a', '10.0.0.*'], { allowlist: R.DEFAULT_ALLOWLIST.concat(['10.0.0.*']) }],
    [['-d', 'ipv4'], { rules: R.rules.filter(r => r.enabled && r.id !== 'ipv4') }],
    [['-e', 'hash'], { rules: R.rules.filter(r => r.enabled || r.id === 'hash') }],
  ];
  for (const [args, opts] of cases) {
    const r = run(['-q', ...args], text);
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(r.stdout, R.redact(text, opts).text, args.join(' '));
  }
});

test('a profile exported from the web page is applied', () => {
  const profile = file('profile.json', JSON.stringify({
    app: 'redacted', version: 1, enabled: { ipv4: false }, template: '#{TYPE}{N}', propagate: true, shortHosts: false,
    terms: [{ value: 'acme', type: 'ORG' }], customRules: [{ name: 'Tickets', pattern: '\\bJIRA-\\d+\\b', type: 'TICKET', flags: '', enabled: true }],
    allowlist: ['localhost'],
  }));
  const text = 'acme JIRA-12 10.0.0.1 web01.corp.local web01 localhost\n';
  const r = run(['-q', '-p', profile], text);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.stdout, '#ORG1 #TICKET1 10.0.0.1 #HOST1 web01 localhost\n');
  // flags win over the profile
  assert.strictEqual(run(['-q', '-p', profile, '-e', 'ipv4'], text).stdout, '#ORG1 #TICKET1 #IP1 #HOST1 web01 localhost\n');
});

test('mapping export matches the web page format and restores', () => {
  const text = sample('app.log');
  const input = file('m.log', text);
  for (const ext of ['json', 'csv']) {
    const map = path.join(tmp, 'm.mapping.' + ext);
    const out = path.join(tmp, 'm.redacted.log');
    const r = run(['-q', input, '-o', out, '-m', map]);
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(fs.statSync(map).mode & 0o777, 0o600, 'mapping readable by others');
    const full = R.redact(text);
    const expected = ext === 'json'
      ? JSON.stringify(Object.fromEntries(full.mapping.map(m => [m.placeholder, { type: m.type, original: m.value, count: m.count }])), null, 2)
      : ['placeholder,type,original,count'].concat(full.mapping.map(m => ['"' + m.placeholder + '"', '"' + m.type + '"', '"' + m.value.replace(/"/g, '""') + '"', m.count].join(','))).join('\r\n');
    assert.strictEqual(fs.readFileSync(map, 'utf8'), expected, ext);
    const back = run(['restore', '-q', '-m', map, out]);
    assert.strictEqual(back.status, 0, back.stderr);
    assert.strictEqual(back.stdout, text, 'restore ' + ext);
  }
});

test('restore reports placeholders that are not in the mapping', () => {
  const map = file('one.json', JSON.stringify({ '<IP_1>': { type: 'IP', original: '10.0.0.5', count: 1 } }));
  const r = run(['restore', '-m', map], 'ping <IP_1> and <IP_2>\nno newline at the end <IP_1>');
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.stdout, 'ping 10.0.0.5 and <IP_2>\nno newline at the end 10.0.0.5');
  assert.match(r.stderr, /2 placeholders restored; 1 not in this mapping: <IP_2>/);
});

test('larger input through stdin (copied to a temporary file) equals redact()', () => {
  let text = '';
  for (let i = 0; i < 70000; i++) text += `${i} 10.${(i >> 8) & 255}.${i & 255}.1 host=node${i % 300}.corp.local node${i % 300} user=u${i % 50}@acme-corp.com\n`;
  const r = run(['-q'], text);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.stdout, R.redact(text).text);
  assert.ok(text.length > R.stream.DEFAULTS.window, 'spans several windows');
  const left = fs.readdirSync(os.tmpdir()).filter(f => f.startsWith('redacted-') && !path.join(os.tmpdir(), f).startsWith(tmp));
  for (const d of left) assert.ok(!fs.existsSync(path.join(os.tmpdir(), d, 'stdin')), 'temporary copy left behind: ' + d);
});

test('threads give the same output as one thread', () => {
  // Small windows so even these inputs are split into many windows across the workers.
  const env = Object.assign({}, process.env, { REDACTED_WINDOW: '2000', REDACTED_OVERLAP: '1024' });
  const runEnv = (args, input) => spawnSync(process.execPath, [BIN, ...args], { input, encoding: 'utf8', env, maxBuffer: 1 << 28 });
  let text = fs.readdirSync(SAMPLES).map(sample).join('\n');
  for (let i = 0; i < 3000; i++) text += `${i} 10.${i & 255}.0.1 node${i % 40}.corp.local node${i % 40} k=${i % 7 ? 'x' : 'password=pw' + (i % 13)}\n`;
  const input = file('threads.log', text);
  for (const extra of [[], ['--no-propagate'], ['-t', 'acme:ORG', '--template', '[{TYPE}-{N}]']]) {
    const one = runEnv(['-q', '-j', '1', input, ...extra]);
    assert.strictEqual(one.status, 0, one.stderr);
    for (const j of ['2', '5']) {
      const many = runEnv(['-j', j, input, ...extra]);
      assert.strictEqual(many.status, 0, many.stderr);
      assert.match(many.stderr, new RegExp(`\\(${j} threads`), 'threads used');
      assert.strictEqual(many.stdout, one.stdout, `-j ${j} ${extra.join(' ')}`);
    }
    // the mapping too, and through stdin
    const m1 = path.join(tmp, 't1.json');
    const m5 = path.join(tmp, 't5.json');
    runEnv(['-q', '-j', '1', '-m', m1], text);
    const viaStdin = runEnv(['-q', '-j', '5', '-m', m5, ...extra], text);
    assert.strictEqual(viaStdin.stdout, runEnv(['-q', '-j', '1', ...extra], text).stdout);
    if (!extra.length) assert.strictEqual(fs.readFileSync(m5, 'utf8'), fs.readFileSync(m1, 'utf8'));
  }
  assert.strictEqual(run(['-j', '0'], '').status, 2);
});

test('usage errors exit with 2, other errors with 1', () => {
  const input = file('u.log', 'x\n');
  assert.strictEqual(run(['--bogus']).status, 2);
  assert.strictEqual(run(['-d', 'nope'], '').status, 2);
  assert.strictEqual(run([input, '-o', input]).status, 2);
  assert.strictEqual(fs.readFileSync(input, 'utf8'), 'x\n', 'input left intact');
  assert.strictEqual(run(['-O'], '').status, 2);
  assert.strictEqual(run(['restore', input]).status, 2);
  assert.strictEqual(run(['--template', 'X'], '').status, 2);
  assert.strictEqual(run([path.join(tmp, 'missing.log')]).status, 1);
  assert.strictEqual(run(['-p', input], '').status, 1);
});

test('--help and --list-rules', () => {
  const h = run(['--help']);
  assert.strictEqual(h.status, 0);
  assert.match(h.stdout, /Usage:/);
  const l = run(['--list-rules']);
  assert.strictEqual(l.status, 0);
  for (const r of R.rules) assert.match(l.stdout, new RegExp('^' + r.id + ' ', 'm'));
});

test('download/redacted-cli.js is up to date and works on its own', () => {
  const { build, OUT } = require('../scripts/build-cli.js');
  assert.ok(fs.readFileSync(OUT, 'utf8') === build(), 'out of date: run `npm run build` and commit the result');
  // Alone in another folder, with and without worker threads.
  const dir = fs.mkdtempSync(path.join(tmp, 'single-'));
  const cli = path.join(dir, 'redacted-cli.js');
  fs.copyFileSync(OUT, cli);
  const text = sample('app.log');
  const input = file('single.log', text);
  for (const j of ['1', '2']) {
    const r = spawnSync(process.execPath, [cli, '-q', '-j', j, input], { cwd: dir, encoding: 'utf8' });
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(r.stdout, R.redact(text).text);
  }
});
