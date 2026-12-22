/* UI wiring. Settings are stored in localStorage; document content never is. */
(function (R) {
  'use strict';

  const $ = id => document.getElementById(id);
  const esc = R.render.escapeHtml;
  const M = R.render.mapping;
  const STORAGE_KEY = 'redacted.settings.v1';
  const THEME_KEY = 'redacted.theme';

  const SAMPLE = [
    '# sample: app config + logs',
    'server:',
    '  host: api01.prod.acme-corp.internal',
    '  listen: 10.20.30.40:8443',
    'database:',
    '  url: postgres://svc_billing:S3cr3t-Pa55@db-main.acme-corp.internal:5432/billing',
    '  password: "hunter2-but-longer"',
    'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
    'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    '',
    '2026-11-10T08:13:02Z INFO  request from 192.168.1.23 user=jane.doe@acme-corp.com id=5f3c2a9e-8b1d-4c7a-9e2f-1a2b3c4d5e6f',
    '2026-11-10T08:13:05Z WARN  retry to api01 via fe80::1ff:fe23:4567:890a (mac 00:1A:2B:3C:4D:5E)',
    '2026-11-10T08:13:09Z DEBUG Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqYW5lIn0.dQw4w9WgXcQ_signature',
    '2026-11-10T08:13:11Z INFO  request from 192.168.1.23 path=/home/jdoe/.ssh/config',
    '2026-11-10T08:13:15Z INFO  health check 127.0.0.1 ok, docs at https://example.com/help',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEpAIBAAKCAQEA1c7+9z5Pad7OejecsQ0bu3aumq7nY0fKfGiDZoMnlBQ3t1Kq',
    'kWFBi0bG3hQ1h0P6qL0Zyv4BV8lXo6rUDl0EXAMPLEONLYDONOTUSE00000000000',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');

  // ---------------------------------------------------------------- settings
  function defaults() {
    return {
      enabled: {},
      template: R.DEFAULT_TEMPLATE,
      propagate: true,
      shortHosts: true,
      terms: [],
      customRules: [],
      allowlist: R.DEFAULT_ALLOWLIST.slice(),
    };
  }

  function sanitize(s) {
    const d = defaults();
    if (!s || typeof s !== 'object') return d;
    return {
      enabled: s.enabled && typeof s.enabled === 'object' ? s.enabled : d.enabled,
      template: typeof s.template === 'string' && s.template.includes('{N}') ? s.template : d.template,
      propagate: s.propagate !== false,
      shortHosts: s.shortHosts !== false,
      terms: Array.isArray(s.terms) ? s.terms.filter(t => t && t.value).map(t => ({ value: String(t.value), type: String(t.type || 'CUSTOM').toUpperCase() })) : d.terms,
      customRules: Array.isArray(s.customRules) ? s.customRules.filter(c => c && c.pattern).map((c, i) => ({
        id: 'custom-' + i, name: String(c.name || c.pattern), pattern: String(c.pattern),
        type: String(c.type || 'CUSTOM').toUpperCase(), flags: String(c.flags || ''), enabled: c.enabled !== false,
      })) : d.customRules,
      allowlist: Array.isArray(s.allowlist) ? s.allowlist.map(String) : d.allowlist,
    };
  }

  function loadSettings() {
    try { return sanitize(JSON.parse(localStorage.getItem(STORAGE_KEY))); } catch (e) { return defaults(); }
  }
  function saveSettings() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(settings)); } catch (e) { /* storage unavailable */ }
  }

  const state = {
    text: '',
    version: 0,         // bumped whenever the text changes
    fileName: null,
    result: null,       // compact spans + line index, see render.js
    resultVersion: -1,  // text version state.result belongs to
    busy: false,
    gridDirty: true,
    tab: 'input',
  };
  let settings = loadSettings();

  // Size thresholds, in characters.
  const SYNC_MAX = 2e5;          // up to this, redact on the main thread (no worker round trip)
  const BOX_MAX = 5e6;           // above this, the text is not put into a textarea
  const VIRTUAL_MIN_LINES = 3000; // above this (or VIRTUAL_MIN_CHARS), the grid renders only visible rows
  const VIRTUAL_MIN_CHARS = 1e6;
  const LINE_CAP = 4000;         // characters shown per column and line in the windowed grid

  const mb = n => (n / 1048576).toFixed(n < 10 * 1048576 ? 1 : 0) + ' MB';

  // The document's result, or null while it is still being computed for new text.
  function current() {
    return state.result && state.resultVersion === state.version ? state.result : null;
  }

  // ---------------------------------------------------------------- worker
  // One worker per kind of job. Starting a job cancels the previous one of that kind by
  // terminating its worker. If workers are unavailable (Chrome blocks them on file:// pages),
  // jobs reject with {fallback: true} and the caller runs on the main thread.
  let workersOk = typeof Worker === 'function';
  function makeJob() {
    let w = null;
    let ready = false;
    let seq = 0;
    let pending = null;
    function settle(fn, value) { const p = pending; pending = null; if (p) p[fn](value); }
    function spawn() {
      try {
        w = new Worker('js/worker.js');
      } catch (e) {
        workersOk = false;
        return false;
      }
      ready = false;
      w.onmessage = e => {
        if (e.data.ready) { ready = true; return; }
        if (!pending || e.data.id !== pending.id) return;
        if (e.data.ok) settle('resolve', e.data.result);
        else settle('reject', new Error(e.data.error));
      };
      w.onerror = e => {
        e.preventDefault();
        if (!ready) workersOk = false; // failed to load: never try again
        w.terminate();
        w = null;
        settle('reject', ready ? new Error(e.message || 'worker failed (out of memory?)') : { fallback: true });
      };
      return true;
    }
    return {
      run(msg) {
        this.cancel();
        if (!workersOk || (!w && !spawn())) return Promise.reject({ fallback: true });
        const id = ++seq;
        return new Promise((resolve, reject) => {
          pending = { id, resolve, reject };
          w.postMessage(Object.assign({ id }, msg));
        });
      },
      cancel() {
        if (!pending) return;
        w.terminate();
        w = null;
        settle('reject', { cancelled: true });
      },
    };
  }
  const jobs = { redact: makeJob(), restore: makeJob() };

  function redactSync(text, opts) {
    const result = R.render.compact(R.redact(text, opts));
    result.index = R.render.lineIndex(text, result);
    return result;
  }

  function isEnabled(rule) {
    return rule.id in settings.enabled ? settings.enabled[rule.id] : rule.enabled;
  }

  function options() {
    return {
      rules: R.rules.filter(isEnabled),
      customRules: settings.customRules.map((c, i) => Object.assign({}, c, { id: 'custom-' + i })),
      terms: settings.terms,
      allowlist: settings.allowlist,
      template: settings.template,
      propagate: settings.propagate,
      shortHosts: settings.shortHosts,
    };
  }

  // ---------------------------------------------------------------- run
  let timer = null;
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(run, state.text.length > 1e6 ? 500 : 150);
  }

  let runSeq = 0;
  let busyTimer = null;
  function setBusy(on, t0) {
    state.busy = on;
    clearInterval(busyTimer);
    $('btnCancel').hidden = !on;
    if (on) {
      const tick = () => { $('status').textContent = `processing ${mb(state.text.length)}… ${Math.round((performance.now() - t0) / 1000)} s`; };
      tick();
      busyTimer = setInterval(tick, 1000);
    }
    renderEmpty();
  }

  function run() {
    clearTimeout(timer);
    timer = null;
    const seq = ++runSeq;
    const text = state.text;
    const version = state.version;
    const opts = options();
    const t0 = performance.now();
    const done = result => { if (seq === runSeq) finish(result, version, t0); };
    if (text.length <= SYNC_MAX) {
      jobs.redact.cancel();
      return done(redactSync(text, opts));
    }
    setBusy(true, t0);
    if (current() === null) { state.gridDirty = true; renderGrid(); }
    const local = () => setTimeout(() => { if (seq === runSeq) done(redactSync(text, opts)); }, 30); // let "processing" paint first
    if (!workersOk) return local();
    const msg = Object.assign({}, opts, { ruleIds: opts.rules.map(r => r.id) });
    delete msg.rules;
    jobs.redact.run({ op: 'redact', text, options: msg }).then(done, err => {
      if (seq !== runSeq || err.cancelled) return;
      if (err.fallback) return local();
      setBusy(false);
      $('status').textContent = 'failed: ' + err.message;
    });
  }

  function cancelRun() {
    runSeq++;
    jobs.redact.cancel();
    setBusy(false);
    $('status').textContent = 'cancelled';
  }

  function finish(result, version, t0) {
    const ms = Math.round(performance.now() - t0);
    setBusy(false);
    state.result = result;
    state.resultVersion = version;
    state.gridDirty = true;
    setBox($('output'), result.text, `The redacted output is ${mb(result.text.length)}, too large to show here. Use Download or Copy, or review it in Side by side.`);
    renderGrid();
    renderCounts();
    renderMapping();
    renderCustom();
    const lines = state.text ? result.index.count : 0;
    const n = result.spans.length;
    $('stats').textContent = state.text ? `${lines.toLocaleString()} lines · ${n.toLocaleString()} redactions · ${M.size(result.mapping).toLocaleString()} unique values` : '';
    $('status').textContent = state.text ? `processed in ${ms.toLocaleString()} ms` : '';
    if (!restore.loaded) runRestore();
  }

  // Shows text in a textarea, or (when it is too large for one) leaves it empty with a note.
  function setBox(ta, text, note) {
    if (ta.dataset.placeholder === undefined) ta.dataset.placeholder = ta.placeholder;
    const big = text.length > BOX_MAX;
    ta.value = big ? '' : text;
    ta.placeholder = big ? note : ta.dataset.placeholder;
    ta.classList.toggle('big', big);
  }

  // ---------------------------------------------------------------- restore
  // The restore input/output and a loaded mapping hold sensitive values: kept in memory only, never stored.
  const restore = {
    loaded: null,   // {name, entries} from a mapping file; null = use the current document's mapping
    fileName: null, // name of an opened redacted file, for the download name
    big: null,      // an opened file too large for the textarea
    output: '',     // restored text
    seq: 0,
  };

  function restoreInput() {
    return restore.big !== null ? restore.big : $('restoreInput').value;
  }

  // A mapping in either form (see render.js); R.restore() needs objects: M.objects().
  function restoreEntries() {
    const r = current();
    return restore.loaded ? restore.loaded.entries : (r ? r.mapping : []);
  }

  function runRestore() {
    const entries = restoreEntries();
    const size = M.size(entries);
    const n = `${size.toLocaleString()} ${size === 1 ? 'entry' : 'entries'}`;
    $('restoreSource').textContent = restore.loaded ? `${restore.loaded.name} (${n})` : `current document (${n})`;
    $('btnMapCurrent').hidden = !restore.loaded;
    const input = restoreInput();
    const status = $('restoreStatus');
    const seq = ++restore.seq;
    jobs.restore.cancel();
    if (!input) {
      showRestored({ text: '', count: 0, used: [], unresolved: [] });
      status.textContent = size ? '' : 'No mapping yet: load an exported mapping file, or redact a document first.';
      status.classList.remove('warn');
      return;
    }
    if (input.length <= SYNC_MAX || !workersOk) return showRestored(R.restore(input, M.objects(entries)));
    status.textContent = `restoring ${mb(input.length)}…`;
    status.classList.remove('warn');
    jobs.restore.run({ op: 'restore', text: input, entries }).then(r => { if (seq === restore.seq) showRestored(r); }, err => {
      if (seq !== restore.seq || err.cancelled) return;
      if (err.fallback) return showRestored(R.restore(input, M.objects(entries)));
      status.textContent = 'restore failed: ' + err.message;
    });
  }

  function showRestored(r) {
    const status = $('restoreStatus');
    restore.output = r.text;
    setBox($('restoreOutput'), r.text, `The restored text is ${mb(r.text.length)}, too large to show here. Use Download or Copy.`);
    if (!restoreInput()) return;
    let msg = `${r.count.toLocaleString()} placeholders restored (${r.used.length.toLocaleString()} distinct)`;
    if (r.unresolved.length) {
      const list = r.unresolved.slice(0, 8).join(', ') + (r.unresolved.length > 8 ? ', …' : '');
      msg += ` · ${r.unresolved.length} not in this mapping: ${list}`;
    }
    status.textContent = msg;
    status.classList.toggle('warn', r.unresolved.length > 0);
  }

  function loadMapping(name, content) {
    try {
      restore.loaded = { name, entries: R.parseMapping(content) };
    } catch (err) {
      toast('Not a mapping file: ' + err.message);
      return false;
    }
    runRestore();
    toast(`Loaded mapping ${name}`);
    return true;
  }

  // On the Restore tab, a dropped/opened .json or .csv that parses as a mapping is loaded as one.
  async function openRestoreFile(file) {
    if (!file) return;
    const text = await file.text();
    if (/\.(json|csv)$/i.test(file.name)) {
      try {
        R.parseMapping(text);
        loadMapping(file.name, text);
        return;
      } catch (e) { /* not a mapping: restore it as a document */ }
    }
    restore.fileName = file.name;
    restore.big = text.length > BOX_MAX ? text : null;
    setBox($('restoreInput'), text, `${file.name} (${mb(text.length)}) is loaded but too large to show here. Type or paste to replace it.`);
    runRestore();
    toast(`Loaded ${file.name}`);
  }

  // ---------------------------------------------------------------- grid
  // Small documents are rendered whole. Large ones are virtual: a spacer gives the scroll height
  // and only the rows around the viewport are in the DOM. Rows wrap, so heights are estimated from
  // the character counts per line (the font is monospace). Browsers cap element heights at a few
  // million pixels, so past MAX_PX the scroll position maps proportionally onto the document.
  const MAX_PX = 8e6;
  const OVERSCAN = 40;
  const view = { on: false, prefix: null, base: 0, lineH: 0, cpr: 0, from: 0, to: 0, total: 0, space: 0, width: 0 };

  const emptyHtml = $('empty').innerHTML;
  function renderEmpty() {
    $('empty').innerHTML = state.busy && !current() ? 'Processing…' : emptyHtml;
  }

  function renderGrid() {
    if (state.tab !== 'compare' || !state.gridDirty) return;
    const grid = $('grid');
    const r = current();
    state.gridDirty = false;
    renderEmpty();
    if (!r || !state.text) {
      view.on = false;
      grid.classList.remove('virtual');
      grid.innerHTML = '';
      return;
    }
    const top = grid.scrollTop;
    const anchor = view.on ? lineAt(virtualTop()) : -1;
    view.on = r.index.count > VIRTUAL_MIN_LINES || state.text.length > VIRTUAL_MIN_CHARS;
    grid.classList.toggle('virtual', view.on);
    if (!view.on) {
      grid.innerHTML = R.render.rows(state.text, r, r.index, 0, r.index.count);
      grid.scrollTop = top;
      return;
    }
    grid.innerHTML = '<div class="vspace"><div class="vwin"></div></div>';
    layout();
    scrollToLine(anchor === -1 ? 0 : Math.min(anchor, r.index.count - 1), anchor === -1 ? top : null);
  }

  // Measures row metrics and estimates every row's height.
  function layout() {
    const grid = $('grid');
    const win = grid.querySelector('.vwin');
    const r = current();
    win.innerHTML = '<div class="row"><span class="ln">1</span><span class="o">x</span><span class="ln">1</span><span class="r">x</span></div>';
    const row = win.firstChild;
    const col = row.children[1];
    const probe = document.createElement('span');
    probe.textContent = 'x'.repeat(200);
    probe.style.whiteSpace = 'pre';
    col.appendChild(probe);
    const charW = probe.getBoundingClientRect().width / 200;
    probe.remove();
    col.innerHTML = '<mark class="hl p0 o">x</mark>';
    const markExtra = Math.max(0, col.firstChild.getBoundingClientRect().width - charW); // highlight padding
    const cs = getComputedStyle(col);
    const contentW = col.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    view.base = row.getBoundingClientRect().height;
    view.lineH = parseFloat(cs.lineHeight) || view.base;
    view.cpr = Math.max(1, Math.floor(contentW / charW + 1e-3));
    view.width = grid.clientWidth;
    const idx = r.index;
    const n = idx.count;
    const prefix = new Float64Array(n + 1);
    const shown = len => len > LINE_CAP ? LINE_CAP + R.render.MORE_CHARS : len;
    const fit = view.cpr * charW;
    const wrapped = (len, marks) => Math.ceil((shown(len) * charW + marks * markExtra) / fit - 1e-6);
    for (let i = 0; i < n; i++) {
      const lines = Math.max(1, wrapped(idx.oLen[i], idx.marks[i]), wrapped(idx.rLen[i], idx.marks[i]));
      prefix[i + 1] = prefix[i] + view.base + (lines - 1) * view.lineH;
    }
    view.prefix = prefix;
    view.total = prefix[n];
    view.space = Math.min(view.total, MAX_PX);
    grid.firstChild.style.height = view.space + 'px';
    view.from = view.to = 0;
  }

  function scrollMax() { return Math.max(0, view.space - $('grid').clientHeight); }
  // Document offset (px) at the top of the viewport.
  function virtualTop() {
    const st = $('grid').scrollTop;
    const max = scrollMax();
    return view.total > view.space && max > 0 ? st / max * Math.max(0, view.total - $('grid').clientHeight) : st;
  }
  function lineAt(y) {
    const p = view.prefix;
    let lo = 0;
    let hi = p.length - 2;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (p[mid] <= y) lo = mid; else hi = mid - 1;
    }
    return lo;
  }
  function scrollToLine(i, scrollTop) {
    const grid = $('grid');
    if (scrollTop !== null && scrollTop !== undefined) grid.scrollTop = scrollTop;
    else {
      const y = view.prefix[i];
      const docMax = Math.max(0, view.total - grid.clientHeight);
      grid.scrollTop = view.total > view.space && docMax > 0 ? y / docMax * scrollMax() : y;
    }
    paint(true);
  }

  function paint(force) {
    const r = current();
    if (!view.on || !r) return;
    const grid = $('grid');
    const n = r.index.count;
    const vh = grid.clientHeight;
    const vt = virtualTop();
    const first = lineAt(vt);
    let last = first;
    while (last < n && view.prefix[last] < vt + vh) last++;
    const scaled = view.total > view.space;
    const margin = OVERSCAN >> 1;
    if (!force && !scaled && first >= view.from + (view.from ? margin : 0) && last <= view.to - (view.to < n ? margin : 0)) return;
    const from = Math.max(0, first - OVERSCAN);
    const to = Math.min(n, last + OVERSCAN);
    const win = grid.querySelector('.vwin');
    win.innerHTML = R.render.rows(state.text, r, r.index, from, to, LINE_CAP);
    win.style.transform = `translateY(${grid.scrollTop - (vt - view.prefix[from])}px)`;
    view.from = from;
    view.to = to;
    correctHeights(win, from);
  }

  // Estimates can be a line off (the browser won't start a wrapped line with some punctuation):
  // replace them with the measured heights of the rendered rows. Rows above the window keep
  // their offsets, so the window does not move.
  function correctHeights(win, from) {
    const p = view.prefix;
    const fixes = [];
    for (let q = 0; q < win.children.length; q++) {
      const n = from + q;
      const d = win.children[q].getBoundingClientRect().height - (p[n + 1] - p[n]);
      if (Math.abs(d) > 0.5) fixes.push(n, d);
    }
    if (!fixes.length) return;
    let acc = 0;
    let f = 0;
    for (let i = fixes[0] + 1; i < p.length; i++) {
      while (f < fixes.length && fixes[f] + 1 === i) { acc += fixes[f + 1]; f += 2; }
      p[i] += acc;
    }
    view.total = p[p.length - 1];
    view.space = Math.min(view.total, MAX_PX);
    $('grid').firstChild.style.height = view.space + 'px';
  }

  // ---------------------------------------------------------------- sidebar
  function renderRules() {
    const groups = {};
    for (const r of R.rules) (groups[r.group] = groups[r.group] || []).push(r);
    let html = '';
    for (const g of Object.keys(groups)) {
      html += `<div class="group-title">${esc(g)}</div>`;
      for (const r of groups[g]) {
        html += `<label class="rule" title="type ${esc(r.type)}"><input type="checkbox" data-rule="${esc(r.id)}"${isEnabled(r) ? ' checked' : ''}>` +
          `<span class="swatch p${R.render.slotFor(r.type)}"></span><span class="name">${esc(r.name)}</span><span class="n" data-count="${esc(r.id)}"></span></label>`;
      }
    }
    html += `<div class="group-title">Propagation</div><div class="rule"><span class="swatch p5"></span><span class="name">Other occurrences of detected values</span><span class="n" data-count="propagated"></span></div>`;
    $('ruleList').innerHTML = html;
  }

  function renderCounts() {
    const counts = state.result ? state.result.counts : {};
    document.querySelectorAll('[data-count]').forEach(el => {
      const n = counts[el.dataset.count] || 0;
      el.textContent = n ? n.toLocaleString() : '';
      el.classList.toggle('hit', n > 0);
    });
    const total = state.result ? state.result.spans.length : 0;
    $('totalCount').textContent = total ? `(${total.toLocaleString()})` : '';
    $('termCount').textContent = settings.terms.length ? `(${settings.terms.length})` : '';
    $('customCount').textContent = settings.customRules.length ? `(${settings.customRules.length})` : '';
    $('allowCount').textContent = `(${settings.allowlist.filter(a => a.trim()).length})`;
  }

  function renderTerms() {
    $('termList').innerHTML = settings.terms.map((t, i) =>
      `<li><span class="v" title="${esc(t.value)}">${esc(t.value)}</span><span class="t p${R.render.slotFor(t.type)}">${esc(t.type)}</span><button class="x" data-del-term="${i}" title="Remove">×</button></li>`
    ).join('');
  }

  function renderCustom() {
    const errors = {};
    for (const e of (state.result && state.result.errors) || []) errors[e.ruleId] = e.message;
    $('customList').innerHTML = settings.customRules.map((c, i) => {
      const err = errors['custom-' + i];
      const n = (state.result && state.result.counts['custom-' + i]) || 0;
      return `<li class="${err ? 'bad' : ''}" title="${esc(err || '/' + c.pattern + '/' + c.flags)}">` +
        `<input type="checkbox" data-toggle-custom="${i}"${c.enabled ? ' checked' : ''}>` +
        `<span class="v">${esc(c.name)}${err ? ' ⚠' : ''}</span><span class="t p${R.render.slotFor(c.type)}">${esc(c.type)}</span>` +
        `<span class="muted">${n || ''}</span><button class="x" data-del-custom="${i}" title="Remove">×</button></li>`;
    }).join('');
  }

  function renderMapping() {
    const mapping = state.result ? state.result.mapping : [];
    const size = M.size(mapping);
    $('mapCount').textContent = size ? `(${size.toLocaleString()})` : '';
    const f = $('mapFilter').value.trim().toLowerCase();
    const shown = [];
    let matches = 0;
    for (let i = 0; i < size; i++) {
      if (f && !M.value(mapping, i).toLowerCase().includes(f) && !M.placeholder(mapping, i).toLowerCase().includes(f)) continue;
      if (matches++ < 1000) shown.push(M.get(mapping, i));
    }
    $('mapTable').tBodies[0].innerHTML = shown.map(m =>
      `<tr><td><span class="hl p${R.render.slotFor(m.type)}">${esc(m.placeholder)}</span></td><td>${esc(m.value.length > 200 ? m.value.slice(0, 200) + '…' : m.value)}</td><td>${m.count}</td></tr>`
    ).join('') + (matches > shown.length ? `<tr><td colspan="3" class="muted">… ${(matches - shown.length).toLocaleString()} more (use export)</td></tr>` : '');
  }

  function renderSettingsForm() {
    $('optTemplate').value = settings.template;
    $('optPropagate').checked = settings.propagate;
    $('optShortHosts').checked = settings.shortHosts;
    $('allowlist').value = settings.allowlist.join('\n');
    renderRules();
    renderTerms();
    renderCustom();
  }

  function changed() {
    saveSettings();
    renderTerms();
    run();
  }

  // ---------------------------------------------------------------- helpers
  let toastTimer = null;
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 2200);
  }

  function download(name, content, type) {
    const blob = new Blob([content], { type: type || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
  }

  function setTab(name) {
    state.tab = name;
    document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.dataset.panel === name));
    if (name === 'compare') {
      if (timer) run();
      renderGrid();
    }
    hidePopover();
  }

  function setText(text, fileName) {
    state.text = text;
    state.version++;
    state.fileName = fileName || null;
    setBox($('input'), text, `${fileName || 'The text'} (${mb(text.length)}) is loaded but too large to show here. Review it in Side by side, or type or paste here to replace it.`);
    $('fileName').textContent = fileName || 'pasted snippet';
    $('fileName').title = fileName ? 'Saves as ' + R.redactedFilename(fileName) : 'Saves as snippet.redacted.txt';
    run();
  }

  async function openFile(file) {
    if (!file) return;
    if (file.size > 300 * 1048576 && !confirm(`${file.name} is ${mb(file.size)}. Files this large may run out of memory in the browser. Continue?`)) return;
    const text = await file.text();
    if (text.slice(0, 8192).includes('\u0000') && !confirm(`${file.name} looks like a binary file. Open it anyway?`)) return;
    setText(text, file.name);
    setTab('compare');
    toast(`Loaded ${file.name}`);
  }

  // ---------------------------------------------------------------- popover
  const pop = $('popover');
  function hidePopover() { pop.hidden = true; pop.innerHTML = ''; }

  function showPopover(html, rect) {
    pop.innerHTML = html;
    pop.hidden = false;
    const w = pop.offsetWidth;
    const h = pop.offsetHeight;
    let x = Math.min(rect.left, window.innerWidth - w - 8);
    let y = rect.bottom + 6;
    if (y + h > window.innerHeight - 8) y = Math.max(8, rect.top - h - 6);
    pop.style.left = Math.max(8, x) + 'px';
    pop.style.top = y + 'px';
  }

  function showSpanInfo(i, el) {
    const r = current();
    const s = r && R.render.span(state.text, r, i);
    if (!s) return;
    const how = s.ruleId === 'propagated' ? 'other occurrence of a detected value'
      : s.ruleId === 'term' ? 'term list'
      : (R.rules.find(r => r.id === s.ruleId) || settings.customRules[+String(s.ruleId).replace('custom-', '')] || { name: s.ruleId }).name;
    const value = s.value.length > 300 ? s.value.slice(0, 300) + '…' : s.value;
    showPopover(
      `<div class="kv"><b>Type</b><span>${esc(s.type)}</span><b>Original</b><span>${esc(value)}</span>` +
      `<b>Placeholder</b><span>${esc(s.placeholder)}</span><b>Found by</b><span>${esc(how)}</span></div>` +
      `<div class="row-buttons"><button class="btn small" data-act="allow">Don't redact this value</button>` +
      `<button class="btn small ghost" data-act="close">Close</button></div>`,
      el.getBoundingClientRect()
    );
    pop.dataset.value = s.value;
  }

  // Returns the selected text in the input textarea or the original column.
  function currentSelection() {
    if (state.tab === 'input') {
      const ta = $('input');
      return ta.value.slice(ta.selectionStart, ta.selectionEnd);
    }
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || !sel.rangeCount) return '';
    const node = sel.anchorNode && (sel.anchorNode.nodeType === 1 ? sel.anchorNode : sel.anchorNode.parentElement);
    if (!node || !node.closest('#grid .o, #output')) return '';
    return sel.toString();
  }

  function promptRedactSelection(rect) {
    const text = currentSelection().trim();
    if (!text) { toast('Select some text in the original first'); return; }
    if (text.includes('\n')) { toast('Select text within a single line'); return; }
    showPopover(
      `<div class="kv"><b>Redact</b><span>${esc(text.length > 120 ? text.slice(0, 120) + '…' : text)}</span></div>` +
      `<div class="row-buttons"><input id="selType" list="typeList" value="CUSTOM" spellcheck="false" aria-label="type">` +
      `<button class="btn small primary" data-act="add-term">Redact everywhere</button>` +
      `<button class="btn small ghost" data-act="close">Cancel</button></div>`,
      rect
    );
    pop.dataset.value = text;
    const input = $('selType');
    input.select();
    input.focus();
  }

  pop.addEventListener('click', e => {
    const act = e.target.dataset && e.target.dataset.act;
    if (!act) return;
    const value = pop.dataset.value;
    if (act === 'allow') {
      settings.allowlist.push(value);
      $('allowlist').value = settings.allowlist.join('\n');
      toast('Added to allowlist');
      changed();
    } else if (act === 'add-term') {
      const type = ($('selType').value || 'CUSTOM').trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_');
      addTerm(value, type);
    }
    hidePopover();
  });
  pop.addEventListener('keydown', e => {
    if (e.key === 'Enter' && e.target.id === 'selType') {
      addTerm(pop.dataset.value, (e.target.value || 'CUSTOM').trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_'));
      hidePopover();
    }
  });

  function addTerm(value, type) {
    if (!value) return;
    if (!settings.terms.some(t => t.value.toLowerCase() === value.toLowerCase())) {
      settings.terms.push({ value, type: type || 'CUSTOM' });
    }
    // Drop it from the allowlist if it was there.
    settings.allowlist = settings.allowlist.filter(a => a.toLowerCase() !== value.toLowerCase());
    $('allowlist').value = settings.allowlist.join('\n');
    toast(`Redacting "${value.length > 40 ? value.slice(0, 40) + '…' : value}" everywhere`);
    changed();
  }

  // ---------------------------------------------------------------- events
  $('input').addEventListener('input', e => {
    if (e.target.classList.contains('big')) return setText(e.target.value, null); // typed over a large file
    state.text = e.target.value;
    state.version++;
    schedule();
  });
  $('input').addEventListener('paste', () => {
    // A paste into an empty box jumps straight to the comparison.
    if (!$('input').value) setTimeout(() => { setText($('input').value, null); setTab('compare'); }, 0);
  });
  $('btnCancel').addEventListener('click', cancelRun);

  const gridEl = $('grid');
  let paintQueued = false;
  gridEl.addEventListener('scroll', () => {
    if (!view.on || paintQueued) return;
    paintQueued = true;
    requestAnimationFrame(() => { paintQueued = false; paint(false); });
  });
  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(() => {
      if (!view.on || !current() || gridEl.clientWidth === view.width || !gridEl.clientWidth) return;
      const anchor = lineAt(virtualTop());
      layout();
      scrollToLine(anchor);
    }).observe(gridEl);
  }

  document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => setTab(t.dataset.tab)));

  $('fileInput').addEventListener('change', e => { openFile(e.target.files[0]); e.target.value = ''; });

  let dragDepth = 0;
  window.addEventListener('dragenter', e => {
    if (!e.dataTransfer || !Array.from(e.dataTransfer.types).includes('Files')) return;
    dragDepth++;
    $('dropOverlay').hidden = false;
  });
  window.addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; $('dropOverlay').hidden = true; } });
  window.addEventListener('dragover', e => e.preventDefault());
  window.addEventListener('drop', e => {
    e.preventDefault();
    dragDepth = 0;
    $('dropOverlay').hidden = true;
    const f = e.dataTransfer && e.dataTransfer.files[0];
    if (f) {
      if (e.target && e.target.id === 'profileInput') return;
      if (state.tab === 'restore') openRestoreFile(f);
      else openFile(f);
    }
  });

  // Restore tab
  $('restoreInput').addEventListener('input', e => {
    restore.fileName = null;
    restore.big = null;
    e.target.classList.remove('big');
    runRestore();
  });
  $('mapInput').addEventListener('change', async e => {
    const f = e.target.files[0];
    e.target.value = '';
    if (f) loadMapping(f.name, await f.text());
  });
  $('restoreFileInput').addEventListener('change', e => { openRestoreFile(e.target.files[0]); e.target.value = ''; });
  $('btnMapCurrent').addEventListener('click', () => { restore.loaded = null; runRestore(); toast('Using the current document\'s mapping'); });
  // Toolbar buttons live in each tab and act on that tab's content.
  async function doCopy() {
    if (state.tab === 'restore') {
      if (!restore.output) return toast('Nothing to copy');
      await copyText(restore.output);
      return toast('Restored text copied');
    }
    if (!state.text) return toast('Nothing to copy');
    if (!current()) return toast('Still processing…');
    await copyText(current().text);
    toast('Redacted text copied');
  }

  // Ctrl+S also lands here: restored text on the Restore tab, the redacted document everywhere else.
  function doDownload() {
    if (state.tab === 'restore') {
      if (!restore.output) return toast('Nothing to download');
      const name = R.restoredFilename(restore.fileName);
      download(name, restore.output);
      return toast('Saved ' + name);
    }
    if (!state.text) return toast('Nothing to download');
    if (!current()) return toast('Still processing…');
    const name = R.redactedFilename(state.fileName);
    download(name, current().text);
    toast('Saved ' + name);
  }

  document.querySelectorAll('[data-action]').forEach(btn => {
    const act = btn.dataset.action;
    if (act === 'selection') btn.addEventListener('mousedown', e => e.preventDefault()); // keep the selection
    btn.addEventListener('click', e => {
      if (act === 'copy') doCopy();
      else if (act === 'download') doDownload();
      else if (act === 'selection') promptRedactSelection(e.currentTarget.getBoundingClientRect());
    });
  });

  $('btnClear').addEventListener('click', () => { setText('', null); setTab('input'); $('input').focus(); });
  $('btnSample').addEventListener('click', () => { setText(SAMPLE, 'sample-app.log'); setTab('compare'); });

  $('btnTheme').addEventListener('click', () => {
    const root = document.documentElement;
    const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem(THEME_KEY, root.dataset.theme); } catch (e) { /* ignore */ }
  });
  // Command-line dialog: a plain download link plus commands to copy.
  $('btnCli').addEventListener('click', () => $('cliDialog').showModal());
  $('btnCliClose').addEventListener('click', () => $('cliDialog').close());
  $('cliDialog').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); }); // backdrop
  // On file:// pages browsers ignore the download attribute and would replace this page (and its text).
  if (location.protocol === 'file:') {
    $('cliDownload').target = '_blank';
    $('cliDownload').rel = 'noopener';
    $('cliLocal').hidden = false;
  }
  $('btnCliProfile').addEventListener('click', () => $('btnProfileExport').click());
  document.querySelectorAll('[data-copy-cmd]').forEach(btn => btn.addEventListener('click', async () => {
    await copyText(btn.previousElementSibling.textContent);
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
  }));

  $('btnSidebar').addEventListener('click', () => document.body.classList.toggle('no-sidebar'));

  // Grid: hover links the original and placeholder, click shows details.
  const grid = $('grid');
  let hovered = [];
  grid.addEventListener('mouseover', e => {
    const m = e.target.closest('mark.hl');
    hovered.forEach(h => h.classList.remove('focus'));
    hovered = m ? Array.from(grid.querySelectorAll(`mark[data-i="${m.dataset.i}"]`)) : [];
    hovered.forEach(h => h.classList.add('focus'));
  });
  grid.addEventListener('click', e => {
    const m = e.target.closest('mark.hl');
    if (m && window.getSelection().isCollapsed) showSpanInfo(+m.dataset.i, m);
  });
  grid.addEventListener('mouseup', () => {
    setTimeout(() => {
      const text = currentSelection();
      if (text && text.trim() && !text.includes('\n')) {
        const r = window.getSelection().getRangeAt(0).getBoundingClientRect();
        promptRedactSelection(r);
      }
    }, 0);
  });

  document.addEventListener('mousedown', e => {
    if (!pop.hidden && !pop.contains(e.target) && !e.target.closest('mark.hl')) hidePopover();
  });
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      doDownload();
    }
    if (e.key === 'Escape') hidePopover();
  });

  // Sidebar controls
  $('ruleList').addEventListener('change', e => {
    const id = e.target.dataset.rule;
    if (!id) return;
    settings.enabled[id] = e.target.checked;
    changed();
  });
  $('optTemplate').addEventListener('input', e => {
    const v = e.target.value;
    if (!v.includes('{N}') && !v.includes('{TYPE}')) return;
    settings.template = v;
    saveSettings();
    schedule();
  });
  $('optPropagate').addEventListener('change', e => { settings.propagate = e.target.checked; changed(); });
  $('optShortHosts').addEventListener('change', e => { settings.shortHosts = e.target.checked; changed(); });

  $('termForm').addEventListener('submit', e => {
    e.preventDefault();
    const v = $('termValue').value.trim();
    if (!v) return;
    addTerm(v, ($('termType').value || 'CUSTOM').trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_'));
    $('termValue').value = '';
  });
  $('termList').addEventListener('click', e => {
    const i = e.target.dataset.delTerm;
    if (i === undefined) return;
    settings.terms.splice(+i, 1);
    changed();
  });

  $('customForm').addEventListener('submit', e => {
    e.preventDefault();
    const pattern = $('customPattern').value;
    const flags = $('customFlags').value.replace(/[^imsuv]/g, '');
    try {
      new RegExp(pattern, flags + 'gd');
    } catch (err) {
      $('customError').textContent = err.message;
      return;
    }
    if (new RegExp(pattern, flags).test('')) {
      $('customError').textContent = 'Pattern matches empty text; make it more specific.';
      return;
    }
    $('customError').textContent = '';
    settings.customRules.push({
      name: $('customName').value.trim() || pattern, pattern, flags,
      type: ($('customType').value || 'CUSTOM').trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_'), enabled: true,
    });
    $('customName').value = '';
    $('customPattern').value = '';
    changed();
  });
  $('customList').addEventListener('click', e => {
    const i = e.target.dataset.delCustom;
    if (i === undefined) return;
    settings.customRules.splice(+i, 1);
    changed();
  });
  $('customList').addEventListener('change', e => {
    const i = e.target.dataset.toggleCustom;
    if (i === undefined) return;
    settings.customRules[+i].enabled = e.target.checked;
    changed();
  });

  $('allowlist').addEventListener('input', e => {
    settings.allowlist = e.target.value.split('\n');
    saveSettings();
    schedule();
  });

  $('mapFilter').addEventListener('input', renderMapping);

  function confirmMappingExport() {
    if (!current() || !M.size(current().mapping)) { toast('No mapping yet'); return false; }
    return confirm('The mapping contains the ORIGINAL sensitive values. Do not share it together with the redacted file.\n\nExport anyway?');
  }
  const baseName = () => R.redactedFilename(state.fileName).replace(/\.[^.]*$/, '');
  $('btnMapJson').addEventListener('click', () => {
    if (!confirmMappingExport()) return;
    const out = {};
    for (const m of M.objects(current().mapping)) out[m.placeholder] = { type: m.type, original: m.value, count: m.count };
    download(baseName() + '.mapping.json', JSON.stringify(out, null, 2), 'application/json');
  });
  $('btnMapCsv').addEventListener('click', () => {
    if (!confirmMappingExport()) return;
    const q = v => '"' + String(v).replace(/"/g, '""') + '"';
    const lines = ['placeholder,type,original,count'].concat(M.objects(current().mapping).map(m => [q(m.placeholder), q(m.type), q(m.value), m.count].join(',')));
    download(baseName() + '.mapping.csv', lines.join('\r\n'), 'text/csv;charset=utf-8');
  });

  $('btnProfileExport').addEventListener('click', () => {
    download('redacted-profile.json', JSON.stringify(Object.assign({ app: 'redacted', version: 1 }, settings), null, 2), 'application/json');
  });
  $('profileInput').addEventListener('change', async e => {
    const f = e.target.files[0];
    e.target.value = '';
    if (!f) return;
    try {
      settings = sanitize(JSON.parse(await f.text()));
      saveSettings();
      renderSettingsForm();
      run();
      toast('Profile imported');
    } catch (err) {
      toast('Could not read profile: ' + err.message);
    }
  });
  $('btnReset').addEventListener('click', () => {
    if (!confirm('Reset all detectors, terms, custom patterns and the allowlist to defaults?')) return;
    settings = defaults();
    saveSettings();
    renderSettingsForm();
    run();
  });

  // ---------------------------------------------------------------- init
  try {
    const theme = localStorage.getItem(THEME_KEY);
    if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;
  } catch (e) { /* ignore */ }
  renderSettingsForm();
  run();
  if (location.hash === '#sample') { setText(SAMPLE, 'sample-app.log'); setTab('compare'); }
  R.app = { setText, setTab, state, run, restore, runRestore, loadMapping, current, view, cancelRun };
})(window.Redacted = window.Redacted || {});
