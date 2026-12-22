/* Minimal in-browser test runner. Open tests.html, or run headless:
 *   google-chrome --headless --dump-dom tests/tests.html | grep summary
 */
(function (R) {
  'use strict';
  const results = [];
  function test(name, fn) {
    try { fn(); results.push({ name, ok: true }); } catch (e) { results.push({ name, ok: false, msg: e.message }); }
  }
  function eq(actual, expected, label) {
    const a = JSON.stringify(actual), b = JSON.stringify(expected);
    if (a !== b) throw new Error(`${label || ''} expected ${b}, got ${a}`);
  }
  function ok(cond, label) { if (!cond) throw new Error(label || 'assertion failed'); }

  const red = (text, opts) => R.redact(text, opts).text;
  // Values detected (by type) in text, ignoring propagation.
  const found = (text, opts) => R.redact(text, Object.assign({ propagate: false }, opts)).spans.map(s => [s.type, s.value]);
  const only = id => ({ rules: R.rules.filter(r => r.id === id), propagate: false, allowlist: [] });

  // ---- detectors: positive & negative --------------------------------
  const cases = {
    ipv4: {
      yes: ['10.0.0.1', '192.168.1.23', '172.16.0.0/12', 'from 8.8.8.8:53', 'ip=100.64.1.1.'],
      no: ['999.1.1.1', '1.2.3', '10.0.0.1.5', 'v1.2.3.4.5', '2026.11.10'],
    },
    ipv6: {
      yes: ['2001:db8::1', 'fe80::1ff:fe23:4567:890a', '2001:0db8:85a3:0000:0000:8a2e:0370:7334', '::ffff:192.0.2.1'],
      no: ['12:34:56', 'std::vector', 'a::', '08:13:02Z'],
    },
    mac: {
      yes: ['00:1A:2B:3C:4D:5E', '00-1a-2b-3c-4d-5e', '001a.2b3c.4d5e'],
      no: ['00:1A:2B:3C:4D', '12:34:56', '00:1A-2B:3C:4D:5E'],
    },
    email: { yes: ['jane.doe@acme-corp.com', 'a+b@x.co.uk'], no: ['@foo', 'user@localhost'] },
    fqdn: {
      yes: ['api01.prod.acme-corp.internal', 'www.google.com', 'db.corp', 'build.example.sh', 'host.local'],
      no: ['nginx.conf', 'README.md', 'app.py', 'config.json', 'java.lang.String', 'file.txt', '1.2.3.in'],
    },
    'kv-secret': {
      yes: ['password=hunter2', 'db_password: "s3cret"', 'api_key=abc123', 'client_secret = xyz789', 'Pwd=Abc;', 'TOKEN: tkn_123'],
      no: ['password_file: /etc/x', 'max_tokens=100', 'author: John', 'password: ${DB_PASS}', 'password: null', 'PasswordAuthentication yes'],
    },
    'auth-header': { yes: ['Authorization: Bearer abcdef123456', 'Basic dXNlcjpwYXNz'], no: ['Bearer x', 'the token'] },
    jwt: { yes: ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqYW5lIn0.sig_part'], no: ['eyJ.short'] },
    'aws-key': { yes: ['AKIAIOSFODNN7EXAMPLE'], no: ['AKIA123', 'XKIAIOSFODNN7EXAMPLE'] },
    'url-cred': { yes: ['postgres://user:pa55@db:5432/x', 'https://bob:secret@host.com/'], no: ['https://host.com/a@b', 'mailto:a@b.com'] },
    'home-user': { yes: ['/home/jdoe/.ssh', 'C:\\Users\\Jane\\Desktop', '/Users/bob/x'], no: ['/home/', '/opt/home'] },
    uuid: { yes: ['5f3c2a9e-8b1d-4c7a-9e2f-1a2b3c4d5e6f'], no: ['5f3c2a9e-8b1d-4c7a-9e2f'] },
    card: { yes: ['4111 1111 1111 1111', '5500-0000-0000-0004', '4111111111111111'], no: ['4111 1111 1111 1112', '1699999999999', '1234567812345678'] },
    'private-key': { yes: ['-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----'], no: ['-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----'] },
    'api-token': { yes: ['sk_' + 'live_' + 'X'.repeat(20), 'ghp_' + 'a'.repeat(36), 'xoxb-1234567890-abc'], no: ['sk_live_short', 'ghp_abc'] },
    'k8s-env-secret': { yes: ['- name: DB_PASSWORD\n  value: s3cr3t', '- name: "STRIPE_API_KEY"\n  value: "abc"'], no: ['- name: DB_HOST\n  value: db1', '- name: DB_PASSWORD\n  valueFrom:'] },
    'host-kv': { yes: ['host: db1', 'HostName bastion01', '"hostname": "web7"', 'server_name shop;'], no: ['host: true', 'Host *', 'host: 8080'] },
  };
  for (const [id, c] of Object.entries(cases)) {
    for (const s of c.yes) test(`${id} matches ${JSON.stringify(s)}`, () => ok(found(s, only(id)).length > 0, 'no match'));
    for (const s of c.no) test(`${id} ignores ${JSON.stringify(s)}`, () => eq(found(s, only(id)), [], 'unexpected match'));
  }

  test('key/value rules do not cross lines', () => {
    eq(red('server:\n  host: db1.corp.local\npassword:\n  user: bob', { shortHosts: false }), 'server:\n  host: <HOST_1>\npassword:\n  user: bob');
  });
  test('kv-secret redacts only the value', () => eq(red('password=hunter2', only('kv-secret')), 'password=<SECRET_1>'));
  test('url-cred keeps scheme and host', () => eq(red('postgres://u:p@db:5432', only('url-cred')), 'postgres://<CREDENTIAL_1>@db:5432'));
  test('ipv4 keeps CIDR together', () => eq(red('net 10.0.0.0/8 ok', only('ipv4')), 'net <IP_1> ok'));

  // ---- engine -------------------------------------------------------------
  test('consistent numbering', () => {
    eq(red('a 10.0.0.5 b 10.0.0.9 c 10.0.0.5'), 'a <IP_1> b <IP_2> c <IP_1>');
  });
  test('numbering is per type', () => {
    eq(red('10.0.0.5 web.corp.local 10.0.0.6', { shortHosts: false }), '<IP_1> <HOST_1> <IP_2>');
  });
  test('hostnames are case-insensitive', () => {
    eq(red('Web.Corp.Local web.corp.local', { shortHosts: false }), '<HOST_1> <HOST_1>');
  });
  test('MAC separators normalize to the same placeholder', () => {
    eq(red('00:1a:2b:3c:4d:5e 00-1A-2B-3C-4D-5E'), '<MAC_1> <MAC_1>');
  });
  test('overlap: URL credential beats email', () => {
    eq(red('https://bob:pw@host.corp/'), 'https://<CREDENTIAL_1>@<HOST_1>/');
  });
  test('overlap: email beats hostname', () => {
    eq(found('mail jane@acme.com now'), [['EMAIL', 'jane@acme.com']]);
  });
  test('default allowlist keeps localhost and 127.0.0.1', () => {
    eq(red('127.0.0.1 localhost 10.1.1.1'), '127.0.0.1 localhost <IP_1>');
  });
  test('allowlist globs', () => {
    eq(red('a.example.com b.acme.com', { allowlist: ['*.example.com'], shortHosts: false }), 'a.example.com <HOST_1>');
  });
  test('propagation catches values outside the pattern context', () => {
    eq(red('password=hunter22\nlogin with hunter22 failed'), 'password=<SECRET_1>\nlogin with <SECRET_1> failed');
  });
  test('propagation respects word boundaries', () => {
    eq(red('password=abc12 abc123'), 'password=<SECRET_1> abc123');
  });
  test('propagation can be turned off', () => {
    eq(red('password=hunter22 hunter22', { propagate: false }), 'password=<SECRET_1> hunter22');
  });
  test('short hostnames propagate', () => {
    eq(red('db01.corp.local is down; ping db01'), '<HOST_1> is down; ping <HOST_2>');
  });
  test('common short labels are not propagated', () => {
    eq(red('www.acme.com and www'), '<HOST_1> and www');
  });
  test('terms are case-insensitive and numbered', () => {
    eq(red('Acme acme ACME', { terms: [{ value: 'acme', type: 'ORG' }] }), '<ORG_1> <ORG_1> <ORG_1>');
  });
  test('custom regex with named group', () => {
    eq(red('ticket JIRA-123 and JIRA-456', { customRules: [{ id: 'c', pattern: 'JIRA-(?<v>\\d+)', type: 'TICKET' }] }), 'ticket JIRA-<TICKET_1> and JIRA-<TICKET_2>');
  });
  test('invalid custom regex reports error and does not throw', () => {
    const r = R.redact('x', { customRules: [{ id: 'bad', pattern: '(' }] });
    eq(r.errors.length, 1);
  });
  test('custom template', () => {
    eq(red('10.0.0.1', { template: '[{TYPE}-{N}]' }), '[IP-1]');
  });
  test('idempotent: redacting redacted text changes nothing', () => {
    const once = red('host: db1\n10.0.0.1 web01.corp.local', { template: '{TYPE}_{N}' });
    eq(red(once, { template: '{TYPE}_{N}' }), once);
  });
  test('PEM block collapses to one placeholder', () => {
    eq(red('a\n-----BEGIN PRIVATE KEY-----\nAAA\nBBB\n-----END PRIVATE KEY-----\nb'), 'a\n<PRIVATE_KEY_1>\nb');
  });
  test('CRLF is preserved', () => {
    eq(red('ip 10.0.0.1\r\nnext\r\n'), 'ip <IP_1>\r\nnext\r\n');
  });
  test('spans point at the right places', () => {
    const r = R.redact('x 10.0.0.1 y');
    const s = r.spans[0];
    eq(['x 10.0.0.1 y'.slice(s.origStart, s.origEnd), r.text.slice(s.redStart, s.redEnd)], ['10.0.0.1', '<IP_1>']);
  });
  test('mapping lists first-seen order and counts', () => {
    const m = R.redact('10.0.0.2 10.0.0.1 10.0.0.2').mapping;
    eq(m.map(x => [x.placeholder, x.value, x.count]), [['<IP_1>', '10.0.0.2', 2], ['<IP_2>', '10.0.0.1', 1]]);
  });
  test('empty input', () => eq(R.redact('').text, ''));

  // ---- rendering ---------------------------------------------------------
  test('HTML is escaped', () => {
    const t = '<script>alert(1)</script> 10.0.0.1 & "x"';
    const html = R.render.sideBySide(t, R.redact(t));
    ok(!html.includes('<script>'), 'raw <script> in output');
    ok(html.includes('&lt;script&gt;'), 'escaped tag missing');
    ok(html.includes('&lt;IP_1&gt;'), 'placeholder not escaped');
  });
  test('one row per original line, continuation rows for collapsed blocks', () => {
    const t = 'a\n-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\nb';
    const div = document.createElement('div');
    div.innerHTML = R.render.sideBySide(t, R.redact(t));
    eq(div.querySelectorAll('.row').length, 5);
    eq(div.querySelectorAll('.row.cont').length, 2);
    const rightNums = Array.from(div.querySelectorAll('.row')).map(r => r.children[2].textContent);
    eq(rightNums, ['1', '2', '', '', '3']);
    eq(div.querySelectorAll('.row')[4].children[3].textContent, 'b');
  });
  test('rendered columns reproduce original and redacted text', () => {
    const t = 'ip 10.0.0.1 and 10.0.0.2\nhost web.corp.local\n\nend';
    const r = R.redact(t);
    const div = document.createElement('div');
    div.innerHTML = R.render.sideBySide(t, r);
    const rows = Array.from(div.querySelectorAll('.row'));
    eq(rows.map(x => x.children[1].textContent).join('\n'), t);
    eq(rows.map(x => x.children[3].textContent).join('\n'), r.text);
  });

  // ---- windowed rendering (large documents) ------------------------------
  const textOf = (html, col) => {
    const div = document.createElement('div');
    div.innerHTML = html;
    return Array.from(div.querySelectorAll('.row')).map(x => x.children[col].textContent);
  };
  const bigSample = [
    'a 10.0.0.1 b', '-----BEGIN PRIVATE KEY-----', 'AAA', '-----END PRIVATE KEY-----', 'host web.corp.local',
    '', 'crlf 10.0.0.2\r', 'x'.repeat(50) + ' 10.0.0.1 ' + 'y'.repeat(50), 'end',
  ].join('\n');
  test('compact spans keep every field', () => {
    const r = R.redact(bigSample);
    const c = R.render.compact(r);
    eq(c.spans.length, r.spans.length);
    eq(r.spans.map((s, i) => R.render.span(bigSample, c, i)), r.spans);
    eq(R.render.span(bigSample, c, r.spans.length), null);
    ok(R.render.compact(c) === c, 'compact is idempotent');
  });
  test('rows for any window equal the same lines of the full render', () => {
    const r = R.render.compact(R.redact(bigSample));
    const idx = R.render.lineIndex(bigSample, r);
    eq(idx.count, bigSample.split('\n').length);
    const full = R.render.sideBySide(bigSample, r);
    eq(R.render.rows(bigSample, r, idx, 0, idx.count), full);
    for (const [a, b] of [[0, 1], [2, 4], [3, 9], [8, 9]]) {
      eq(textOf(R.render.rows(bigSample, r, idx, a, b), 3), textOf(full, 3).slice(a, b), `window ${a}-${b}`);
      eq(textOf(R.render.rows(bigSample, r, idx, a, b), 2), textOf(full, 2).slice(a, b), `numbers ${a}-${b}`);
    }
  });
  test('line index lengths match the rendered columns', () => {
    const r = R.render.compact(R.redact(bigSample));
    const idx = R.render.lineIndex(bigSample, r);
    const full = R.render.sideBySide(bigSample, r);
    eq(Array.from(idx.oLen), textOf(full, 1).map(t => t.length));
    eq(Array.from(idx.rLen), textOf(full, 3).map(t => t.length));
  });
  test('long lines are cut at the cap with a marker', () => {
    const t = 'k ' + 'z'.repeat(30) + ' 10.0.0.1 tail';
    const r = R.render.compact(R.redact(t));
    const idx = R.render.lineIndex(t, r);
    const html = R.render.rows(t, r, idx, 0, 1, 20);
    const div = document.createElement('div');
    div.innerHTML = html;
    const o = div.querySelector('.o');
    ok(o.querySelector('.more'), 'marker missing');
    eq(o.textContent.replace(/….*$/, ''), t.slice(0, 20));
    ok(!o.querySelector('mark'), 'span past the cap rendered');
    eq(R.render.rows(t, r, idx, 0, 1, 1000), R.render.rows(t, r, idx, 0, 1));
  });

  test('packed mapping reads like the array form', () => {
    const r = R.redact(bigSample);
    const p = R.render.packMapping(r.mapping);
    const M = R.render.mapping;
    eq(M.size(p), r.mapping.length);
    eq(M.objects(p), r.mapping);
    eq(r.mapping.map((m, i) => [M.type(p, i), M.value(p, i), M.placeholder(p, i), M.count(p, i)]), r.mapping.map(m => [m.type, m.value, m.placeholder, m.count]));
    const c = R.render.compact(Object.assign({}, r, { mapping: p }));
    eq(R.render.rows(bigSample, c, R.render.lineIndex(bigSample, c), 0, 9), R.render.sideBySide(bigSample, r));
    eq(M.size(R.render.packMapping([])), 0);
  });

  // ---- streaming -----------------------------------------------------------
  // Streamed output must equal redact() on the whole text, whatever the window and chunk sizes.
  const streamSample = [
    'host: api01.prod.acme-corp.internal and api01 again',
    'name: DB_PASSWORD', '  value: s3cr3tVal', 'echo s3cr3tVal 10.20.30.40 web01.corp.local WEB01',
    '-----BEGIN RSA PRIVATE KEY-----', 'MIIEpAIBAAKCAQEA1c7+9z5Pad7OejecsQ0bu3aumq7nY0fKfGiDZoMnlBQ3t1Kq', '-----END RSA PRIVATE KEY-----',
    'İstanbul acme ACME 00-1a-2b-3c-4d-5e and 00:1A:2B:3C:4D:5E', 'user=jane.doe@acme-corp.com path=/home/jdoe/x token=abcDEF123456',
  ].join('\n');
  const streamText = Array.from({ length: 12 }, (_, i) => streamSample.replace(/10\.20\.30\.40/, '10.20.30.' + i)).join('\r\n');
  const same = (opts, sizes, chunk) => {
    const a = R.redact(streamText, opts);
    const b = R.stream.redactText(streamText, opts, sizes, chunk);
    eq(b.text, a.text, 'text');
    eq(b.mapping, a.mapping, 'mapping');
    eq(b.counts, a.counts, 'counts');
  };
  test('stream equals redact() with tiny windows and chunks', () => {
    for (const sizes of [{ window: 300, overlap: 256 }, { window: 700, overlap: 400 }]) {
      for (const chunk of [1, 13, 4096]) same(undefined, sizes, chunk);
    }
  });
  test('stream equals redact() with options', () => {
    const sizes = { window: 400, overlap: 300 };
    same({ propagate: false }, sizes, 50);
    same({ shortHosts: false, template: '[{TYPE}-{N}]' }, sizes, 50);
    same({ terms: [{ value: 'acme', type: 'ORG' }], customRules: [{ id: 'custom-0', pattern: 'api(?<v>\\d+)', type: 'API' }] }, sizes, 50);
  });
  test('stream passes and edge cases', () => {
    eq(R.stream.create({ propagate: false }).passes, 1);
    eq(R.stream.create().passes, 2);
    eq(R.stream.redactText('').text, '');
    eq(R.stream.redactText('10.0.0.1').text, '<IP_1>');
    eq(R.stream.redactText('a\n', undefined, { window: 2, overlap: 1 }, 1).text, 'a\n');
    let threw = false;
    try { R.stream.create(undefined, { window: 10, overlap: 10 }); } catch (e) { threw = true; }
    ok(threw, 'overlap >= window accepted');
  });
  test('stream reports spans with output positions', () => {
    const spans = [];
    const s = R.stream.create({ onSpan: x => spans.push(x) }, { window: 300, overlap: 256 });
    let out = '';
    for (let p = 1; p <= s.passes; p++) { s.begin(); out = s.write(streamText) + s.end(); }
    const full = R.redact(streamText);
    eq(spans.map(x => [x.origStart, x.origEnd, x.redStart, x.redEnd, x.placeholder]), full.spans.map(x => [x.origStart, x.origEnd, x.redStart, x.redEnd, x.placeholder]));
    ok(spans.every(x => out.slice(x.redStart, x.redEnd) === x.placeholder), 'redStart/redEnd');
  });
  test('parallel windows (any order, any worker) equal redact()', () => {
    const clone = x => structuredClone(x); // like crossing a thread boundary
    let seed = 7;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    for (const opts of [undefined, { propagate: false }, { terms: [{ value: 'acme', type: 'ORG' }], shortHosts: false }]) {
      for (const sizes of [{ window: 300, overlap: 256 }, { window: 700, overlap: 400 }]) {
        const c = R.stream.coordinator(opts, sizes);
        const workers = [R.stream.windowWorker(opts), R.stream.windowWorker(opts)];
        let out = '';
        for (let p = 1; p <= c.passes; p++) {
          c.begin();
          if (c.needsKnown()) { const e = clone(c.knownEntries()); workers.forEach(w => w.setKnown(e)); }
          const jobs = [];
          for (let i = 0; i < streamText.length; i += 97) jobs.push(...c.write(streamText.slice(i, i + 97)));
          jobs.push(...c.end());
          const results = new Map();
          for (const j of jobs.slice().sort(() => rnd() - 0.5)) results.set(j.seq, clone(workers[rnd() < 0.5 ? 0 : 1].run(clone(j))));
          out = '';
          for (const j of jobs) {
            let r = c.accept(j, results.get(j.seq));
            if (r.rerun) r = c.accept(j, clone(workers[0].run(clone(j), clone(r.rerun))), true);
            out += r.output;
          }
        }
        const full = R.redact(streamText, opts);
        eq(out, full.text, 'text');
        eq(c.mappingObjects(), full.mapping, 'mapping');
        eq(c.counts, full.counts, 'counts');
      }
    }
  });
  test('terms keep their position after characters whose lowercase is longer', () => {
    eq(R.redact('İstanbul İ acme and ACME', { terms: [{ value: 'acme', type: 'ORG' }] }).text, 'İstanbul İ <ORG_1> and <ORG_1>');
  });

  // ---- filenames ---------------------------------------------------------
  test('filenames', () => {
    eq([
      'app.log', 'nginx.conf', 'a.tar.gz', 'Dockerfile', '.env', 'x.y.yaml', '', null,
    ].map(R.redactedFilename), [
      'app.redacted.log', 'nginx.redacted.conf', 'a.redacted.tar.gz', 'Dockerfile.redacted', '.env.redacted', 'x.y.redacted.yaml', 'snippet.redacted.txt', 'snippet.redacted.txt',
    ]);
  });

  test('restored filenames', () => {
    eq(['app.redacted.log', 'Dockerfile.redacted', 'a.redacted.tar.gz', 'notes.txt', '', null].map(R.restoredFilename),
      ['app.restored.log', 'Dockerfile.restored', 'a.restored.tar.gz', 'notes.restored.txt', 'snippet.restored.txt', 'snippet.restored.txt']);
  });

  // ---- restore -----------------------------------------------------------
  const ROUNDTRIP = 'server:\n  host: api01.prod.acme-corp.internal\n  password: "hunter2-but-longer"\n' +
    'from 10.0.0.1 to 10.0.0.12 user=jane@acme.com\r\nretry api01\n' +
    '-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n';
  // Mirrors the JSON and CSV exports in app.js.
  const toJson = mapping => { const o = {}; for (const m of mapping) o[m.placeholder] = { type: m.type, original: m.value, count: m.count }; return JSON.stringify(o, null, 2); };
  const toCsv = mapping => { const q = v => '"' + String(v).replace(/"/g, '""') + '"'; return ['placeholder,type,original,count'].concat(mapping.map(m => [q(m.placeholder), q(m.type), q(m.value), m.count].join(','))).join('\r\n'); };

  test('restore round-trips with the in-memory mapping', () => {
    const r = R.redact(ROUNDTRIP);
    ok(r.mapping.length >= 6, 'expected several mapping entries');
    eq(R.restore(r.text, r.mapping).text, ROUNDTRIP);
  });
  test('restore round-trips through the JSON export', () => {
    const r = R.redact(ROUNDTRIP);
    eq(R.restore(r.text, R.parseMapping(toJson(r.mapping))).text, ROUNDTRIP);
  });
  test('restore round-trips through the CSV export (quotes, newlines)', () => {
    const t = 'password="a,b""c" and ' + ROUNDTRIP;
    const r = R.redact(t);
    eq(R.restore(r.text, R.parseMapping(toCsv(r.mapping))).text, t);
  });
  test('restore round-trips with a custom template', () => {
    for (const template of ['[{TYPE}-{N}]', '{TYPE}_{N}', '__{N}_{TYPE}__']) {
      const r = R.redact(ROUNDTRIP, { template });
      eq(R.restore(r.text, r.mapping).text, ROUNDTRIP, template);
    }
  });
  test('restore: <IP_12> is not read as <IP_1> + "2"', () => {
    const m = [{ placeholder: '<IP_1>', value: 'A' }, { placeholder: '<IP_12>', value: 'B' }];
    eq(R.restore('<IP_12> <IP_1>', m).text, 'B A');
  });
  test('restore: undelimited template respects word edges', () => {
    const m = [{ placeholder: 'IP_1', value: 'A', type: 'IP' }];
    eq(R.restore('IP_1 IP_12 XIP_1 IP_1.', m).text, 'A IP_12 XIP_1 A.');
  });
  test('restore works on free text and reports counts', () => {
    const r = R.restore('<HOST_1> cannot reach <IP_1>; <HOST_1> again', [
      { placeholder: '<HOST_1>', value: 'db1.corp', type: 'HOST' }, { placeholder: '<IP_1>', value: '10.0.0.5', type: 'IP' }]);
    eq([r.text, r.count, r.used.map(u => [u.placeholder, u.count])], ['db1.corp cannot reach 10.0.0.5; db1.corp again', 3, [['<HOST_1>', 2], ['<IP_1>', 1]]]);
  });
  test('restore reports placeholders missing from the mapping', () => {
    const r = R.restore('<IP_1> <IP_7> <SECRET_2> <IP_1> <b>', [{ placeholder: '<IP_1>', value: 'x', type: 'IP' }]);
    eq(r.unresolved, ['<IP_7>', '<SECRET_2>']);
  });
  test('restore does not re-expand values that look like placeholders', () => {
    const m = [{ placeholder: '<A_1>', value: '<A_2>', type: 'A' }, { placeholder: '<A_2>', value: 'z', type: 'A' }];
    eq(R.restore('<A_1>', m).text, '<A_2>');
  });
  test('parseMapping accepts arrays and rejects other JSON/CSV', () => {
    eq(R.parseMapping('[{"placeholder":"<X_1>","value":"v"}]'), [{ placeholder: '<X_1>', type: '', value: 'v' }]);
    eq(R.parseMapping('﻿placeholder,original\n<X_1>,v\n'), [{ placeholder: '<X_1>', type: '', value: 'v' }]);
    for (const bad of ['{"app":"redacted","version":1}', '[1,2]', 'a,b\n1,2', '{}', '']) {
      let threw = false;
      try { R.parseMapping(bad); } catch (e) { threw = true; }
      ok(threw, 'accepted ' + JSON.stringify(bad));
    }
  });

  // ---- report ----------------------------------------------------------------
  const failed = results.filter(r => !r.ok);
  document.getElementById('summary').textContent = `${failed.length ? 'FAIL' : 'PASS'}: ${results.length - failed.length}/${results.length} passed`;
  document.getElementById('summary').className = failed.length ? 'fail' : 'pass';
  document.getElementById('log').innerHTML = results
    .sort((a, b) => a.ok - b.ok)
    .map(r => `<div class="${r.ok ? 'pass' : 'fail'}">${r.ok ? '✓' : '✗'} ${R.render.escapeHtml(r.name)}${r.ok ? '' : ' — ' + R.render.escapeHtml(r.msg)}</div>`)
    .join('');
})(window.Redacted);
