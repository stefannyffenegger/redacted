/*
 * Redaction engine. Pure functions, no DOM access.
 *
 *   Redacted.redact(text, options) -> {
 *     text,      redacted text
 *     spans,     [{origStart, origEnd, redStart, redEnd, type, value, placeholder, ruleId}]
 *     mapping,   [{type, value, placeholder, count}]  (first-seen order)
 *     counts,    {ruleId: n}
 *     errors,    [{ruleId, message}]  (invalid custom regexes)
 *   }
 *
 *   Redacted.restore(text, entries) reverses it using a mapping (see below).
 */
(function (R) {
  'use strict';

  const DEFAULT_TEMPLATE = '<{TYPE}_{N}>';
  const DEFAULT_ALLOWLIST = ['127.0.0.1', '0.0.0.0', '255.255.255.255', 'localhost', 'localhost.localdomain', '::1', 'example.com', '*.example.com', 'example.org', 'example.net'];

  // Common first labels that should not be redacted as standalone short hostnames.
  const COMMON_LABELS = new Set(['www', 'mail', 'smtp', 'imap', 'pop', 'pop3', 'ftp', 'api', 'app', 'web', 'dns', 'ns1', 'ns2', 'vpn', 'git', 'dev', 'test', 'prod', 'stage', 'staging', 'admin', 'auth', 'login', 'docs', 'blog', 'shop', 'static', 'cdn', 'assets', 'media', 'img', 'images', 'files', 'download', 'downloads', 'update', 'updates', 'repo', 'mirror', 'proxy', 'gateway', 'portal', 'status', 'help', 'support', 'internal', 'local', 'corp', 'home', 'server', 'client', 'host', 'node', 'master', 'main', 'default', 'service', 'services', 'cluster', 'kube', 'kubernetes', 'docker', 'registry', 'github', 'gitlab', 'google', 'amazonaws', 'azure', 'cloudflare', 'microsoft', 'apple', 'ubuntu', 'debian', 'fedora', 'redhat', 'centos', 'archive', 'security', 'login']);

  // Types compared case-insensitively when numbering placeholders.
  const CASE_INSENSITIVE_TYPES = new Set(['HOST', 'EMAIL', 'IPV6', 'MAC', 'UUID']);

  const regexCache = new Map();

  function compile(source, flags) {
    const key = flags + '\u0000' + source;
    let re = regexCache.get(key);
    if (!re) {
      re = new RegExp(source, flags);
      regexCache.set(key, re);
    }
    re.lastIndex = 0;
    return re;
  }

  function escapeRegExp(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function uniqFlags(flags) {
    return Array.from(new Set(flags.split(''))).join('');
  }

  function normalize(type, value, caseInsensitive) {
    let v = value;
    if (type === 'MAC') v = v.replace(/-/g, ':');
    if (caseInsensitive || CASE_INSENSITIVE_TYPES.has(type)) v = v.toLowerCase();
    return v;
  }

  function buildAllowlist(entries) {
    const exact = new Set();
    const globs = [];
    for (const raw of entries || []) {
      const e = String(raw).trim();
      if (!e || e.startsWith('#')) continue;
      if (e.includes('*') || e.includes('?')) {
        const src = '^' + e.split('').map(c => c === '*' ? '.*' : c === '?' ? '.' : escapeRegExp(c)).join('') + '$';
        globs.push(new RegExp(src, 'i'));
      } else {
        exact.add(e.toLowerCase());
      }
    }
    return value => {
      const v = value.toLowerCase();
      return exact.has(v) || globs.some(g => g.test(value));
    };
  }

  function placeholderMatcher(template) {
    const src = escapeRegExp(template)
      .replace(escapeRegExp('{TYPE}'), '[A-Z0-9_]+')
      .replace(escapeRegExp('{N}'), '\\d+');
    return new RegExp('^' + src + '$');
  }

  // Runs one regex rule over the text and pushes candidate matches.
  function collect(text, rule, re, out) {
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      let start, end, value;
      const named = m.indices.groups && m.indices.groups.v;
      if (named) {
        [start, end] = named;
        value = m.groups.v;
      } else if (rule.capture) {
        const idx = m.indices[rule.capture];
        if (!idx) continue;
        [start, end] = idx;
        value = m[rule.capture];
      } else {
        start = m.index;
        end = m.index + m[0].length;
        value = m[0];
      }
      if (!value) continue;
      if (rule.validate && !rule.validate(value)) continue;
      out.push({ start, end, value, type: rule.type, priority: rule.priority, ruleId: rule.id, ci: !!rule.ci });
    }
  }

  // Lowercase that keeps every character's position: characters whose lowercase form is longer
  // (e.g. "İ" -> "i̇") are left as they are, so offsets in the result match the original.
  function lowerSameLength(s) {
    return s.toLowerCase().length === s.length ? s.toLowerCase()
      : s.replace(/[A-Z]|[^\x00-\x7f]/g, c => { const l = c.toLowerCase(); return l.length === 1 ? l : c; });
  }

  // Finds literal terms case-insensitively (substring match: over-redacting is the safe side).
  function collectTerms(text, lower, terms, out) {
    for (const t of terms) {
      const value = String(t.value || '').trim();
      if (!value) continue;
      const needle = lowerSameLength(value);
      let i = lower.indexOf(needle);
      while (i !== -1) {
        out.push({ start: i, end: i + needle.length, value: text.slice(i, i + needle.length), type: t.type || 'CUSTOM', priority: 99, ruleId: 'term', ci: true });
        i = lower.indexOf(needle, i + needle.length);
      }
    }
  }

  // Accepts candidates greedily by priority, then length, rejecting overlaps.
  function resolve(candidates, occupied, accepted) {
    candidates.sort((a, b) => (b.priority - a.priority) || ((b.end - b.start) - (a.end - a.start)) || (a.start - b.start));
    for (const c of candidates) {
      let free = true;
      for (let i = c.start; i < c.end; i++) {
        if (occupied[i]) { free = false; break; }
      }
      if (!free) continue;
      occupied.fill(1, c.start, c.end);
      accepted.push(c);
    }
  }

  /*
   * The engine in steps, shared by redact() (whole text) and stream.js (windows of a large file):
   *   prepare(options)             compile rules, allowlist, template once
   *   detect(ctx, text)            candidates from rules and terms
   *   addKnown(ctx, known, spans)  remember detected values for propagation
   *   propagationMatcher(known)    finds other occurrences of known values
   *   numberer(template)           consistent placeholders, in order of first appearance
   */
  function prepare(options) {
    const opts = options || {};
    const ctx = {
      template: opts.template || DEFAULT_TEMPLATE,
      isAllowed: buildAllowlist(opts.allowlist || DEFAULT_ALLOWLIST),
      terms: opts.terms || [],
      propagate: opts.propagate !== false,
      shortHosts: opts.shortHosts !== false,
      compiled: [],
      errors: [],
    };
    const isPlaceholder = placeholderMatcher(ctx.template);
    ctx.keep = c => !ctx.isAllowed(c.value) && !isPlaceholder.test(c.value);

    const rules = (opts.rules || R.rules.filter(r => r.enabled)).slice();
    for (const cr of opts.customRules || []) {
      if (cr.enabled === false || !cr.pattern) continue;
      rules.push({
        id: cr.id || 'custom', type: (cr.type || 'CUSTOM').toUpperCase(), priority: 98,
        pattern: cr.pattern, flags: (cr.flags || '').replace(/[gdy]/g, ''), ci: /i/.test(cr.flags || ''),
      });
    }
    for (const rule of rules) {
      try {
        ctx.compiled.push({ rule, re: compile(rule.pattern, uniqFlags('gd' + (rule.flags || ''))) });
      } catch (e) {
        ctx.errors.push({ ruleId: rule.id, message: e.message });
      }
    }
    return ctx;
  }

  function detect(ctx, text) {
    const candidates = [];
    for (const { rule, re } of ctx.compiled) {
      re.lastIndex = 0;
      collect(text, rule, re, candidates);
    }
    if (ctx.terms.length) collectTerms(text, lowerSameLength(text), ctx.terms, candidates);
    return candidates.filter(ctx.keep);
  }

  // known: normalized value -> {type, ci, priority}. When two rules found the same value, the
  // higher priority (then the earlier one) decides its type, whatever order spans arrive in.
  // `own` (optional) copies a string that is about to be kept: see stream.js.
  function addKnown(ctx, known, spans, own) {
    const add = (type, value, ci, priority) => {
      if (value.length < 3) return;
      const key = normalize(type, value, ci);
      const k = known.get(key);
      if (!k) known.set(own ? own(key) : key, { type, ci: ci || CASE_INSENSITIVE_TYPES.has(type), priority });
      else if (priority > k.priority) Object.assign(k, { type, ci: ci || CASE_INSENSITIVE_TYPES.has(type), priority });
    };
    for (const c of spans) {
      if (c.value.includes('\n')) continue;
      add(c.type, c.value, c.ci, c.priority);
      if (ctx.shortHosts && c.type === 'HOST' && c.value.includes('.')) {
        const label = c.value.split('.')[0];
        if (label.length >= 4 && !/^\d+$/.test(label) && !COMMON_LABELS.has(label.toLowerCase()) && !ctx.isAllowed(label)) {
          add('HOST', label, true, c.priority);
        }
      }
    }
  }

  // Merges [key, type, ci, priority] entries (another thread's addKnown()) with the same rule.
  function mergeKnown(known, entries, own) {
    for (const [key, type, ci, priority] of entries) {
      const k = known.get(key);
      if (!k) known.set(own ? own(key) : key, { type, ci, priority });
      else if (priority > k.priority) Object.assign(k, { type, ci, priority });
    }
  }

  function isAlnum(code) {
    return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
  }

  /*
   * Finds occurrences of known values that are not glued to other letters or digits, scanning left
   * to right and taking the longest value at each position (what one big alternation regex would
   * do, but without building a regex from possibly millions of values). Values are indexed by their
   * first three characters (values are at least three long). Case-insensitive values are matched
   * in a separate scan, as before.
   */
  function propagationMatcher(known) {
    const groups = [];
    for (const ci of [true, false]) {
      const prefixes = new Map(); // first 3 chars -> distinct lengths, longest first
      const firsts = new Uint8Array(65536); // 1 for possible first char codes (checked for every character)
      for (const [key, info] of known) {
        if (info.ci !== ci) continue;
        const p = key.slice(0, 3);
        let lens = prefixes.get(p);
        if (!lens) prefixes.set(p, lens = []);
        if (!lens.includes(key.length)) lens.push(key.length);
        firsts[key.charCodeAt(0)] = 1;
        if (ci) firsts[key[0].toUpperCase().charCodeAt(0)] = 1;
      }
      for (const lens of prefixes.values()) lens.sort((a, b) => b - a);
      if (prefixes.size) groups.push({ ci, prefixes, firsts });
    }
    return {
      find(text, out) {
        const n = text.length;
        for (const { ci, prefixes, firsts } of groups) {
          for (let p = 0; p < n; p++) {
            if (!firsts[text.charCodeAt(p)] || (p > 0 && isAlnum(text.charCodeAt(p - 1)))) continue;
            const pre = ci ? text.substr(p, 3).toLowerCase() : text.substr(p, 3);
            const lens = prefixes.get(pre);
            if (!lens) continue;
            for (const len of lens) {
              const e = p + len;
              if (e > n || (e < n && isAlnum(text.charCodeAt(e)))) continue;
              const value = text.slice(p, e);
              const info = known.get(ci ? value.toLowerCase() : value);
              if (!info || info.ci !== ci) continue;
              out.push({ start: p, end: e, value, type: info.type, priority: 10, ruleId: 'propagated', ci: info.ci });
              p = e - 1;
              break;
            }
          }
        }
      },
    };
  }

  // Placeholder numbering. Entries are kept as parallel arrays (no object per value), so a
  // streamed file with millions of unique values stays small; toObjects() builds the usual mapping.
  // Spans with the same key share a placeholder.
  function entryKey(c) {
    return c.type + '\u0000' + normalize(c.type, c.value, c.ci);
  }

  function numberer(template, own) {
    const byKey = new Map();
    const perType = new Map();
    const types = [];
    const typeOf = new Map();
    const values = [];
    const placeholders = [];
    let typeIdx = new Uint16Array(1024);
    let counts = new Uint32Array(1024);
    const grow = a => { const b = new a.constructor(a.length * 2); b.set(a); return b; };
    return {
      get size() { return values.length; },
      // Index of the entry for span c (created on first sight); counts the occurrence.
      entry(c) {
        return this.add(entryKey(c), c.type, c.value, 1);
      },
      // The same by key (see entryKey), counting n occurrences: for values deduplicated elsewhere.
      add(key, type, value, n) {
        let i = byKey.get(key);
        if (i === undefined) {
          i = values.length;
          if (i === typeIdx.length) { typeIdx = grow(typeIdx); counts = grow(counts); }
          let t = typeOf.get(type);
          if (t === undefined) { t = types.length; types.push(type); typeOf.set(type, t); }
          const number = (perType.get(type) || 0) + 1;
          perType.set(type, number);
          typeIdx[i] = t;
          values.push(own ? own(value) : value);
          placeholders.push(template.split('{TYPE}').join(type).split('{N}').join(String(number)));
          byKey.set(own ? own(key) : key, i);
        }
        counts[i] += n;
        return i;
      },
      placeholder: i => placeholders[i],
      get(i) { return { type: types[typeIdx[i]], value: values[i], placeholder: placeholders[i], count: counts[i] }; },
      toObjects() {
        const out = new Array(values.length);
        for (let i = 0; i < values.length; i++) out[i] = this.get(i);
        return out;
      },
    };
  }

  function redact(text, options) {
    const ctx = prepare(options);
    const counts = {};
    const occupied = new Uint8Array(text.length);
    const accepted = [];
    resolve(detect(ctx, text), occupied, accepted);

    // Propagation: redact every other verbatim occurrence of detected values.
    if (ctx.propagate && accepted.length) {
      const known = new Map();
      addKnown(ctx, known, accepted);
      const extra = [];
      if (known.size) propagationMatcher(known).find(text, extra);
      resolve(extra.filter(ctx.keep), occupied, accepted);
    }

    accepted.sort((a, b) => a.start - b.start);

    // Number placeholders in order of first appearance.
    const num = numberer(ctx.template);
    let out = '';
    let pos = 0;
    const spans = [];
    for (const c of accepted) {
      const placeholder = num.placeholder(num.entry(c));
      counts[c.ruleId] = (counts[c.ruleId] || 0) + 1;
      out += text.slice(pos, c.start);
      const redStart = out.length;
      out += placeholder;
      spans.push({ origStart: c.start, origEnd: c.end, redStart, redEnd: out.length, type: c.type, value: c.value, placeholder, ruleId: c.ruleId });
      pos = c.end;
    }
    out += text.slice(pos);

    return { text: out, spans, mapping: num.toObjects(), counts, errors: ctx.errors };
  }

  // ---------------------------------------------------------------- restore

  // Minimal RFC 4180 CSV parser: quoted fields may contain commas, quotes ("") and newlines.
  function parseCsv(text) {
    const rows = [];
    let row = [], field = '', quoted = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (quoted) {
        if (c === '"') {
          if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
        } else field += c;
      } else if (c === '"') quoted = true;
      else if (c === ',') { row.push(field); field = ''; }
      else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(field); rows.push(row); row = []; field = '';
      } else field += c;
    }
    if (quoted) throw new Error('unterminated quoted field');
    if (field || row.length) { row.push(field); rows.push(row); }
    return rows.filter(r => r.length > 1 || r[0] !== '');
  }

  /*
   * Parses an exported mapping into [{placeholder, type, value}]. Accepts:
   *   JSON object  {"<IP_1>": {"type": "IP", "original": "10.0.0.5", "count": 2}, ...}  (the export format)
   *   JSON array   [{"placeholder": "<IP_1>", "original"|"value": "10.0.0.5", "type": "IP"}, ...]
   *   CSV          placeholder,type,original[,count]  (header required)
   * Throws if the content is not a mapping.
   */
  function parseMapping(content) {
    const src = String(content || '').replace(/^﻿/, '');
    const trimmed = src.trim();
    let entries;
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const data = JSON.parse(trimmed);
      const list = Array.isArray(data) ? data : Object.keys(data).map(k => Object.assign({ placeholder: k }, data[k]));
      entries = list.map(e => {
        if (!e || typeof e !== 'object') throw new Error('not a mapping');
        const value = 'original' in e ? e.original : e.value;
        if (typeof e.placeholder !== 'string' || typeof value !== 'string') throw new Error('not a mapping: each entry needs a placeholder and an original value');
        return { placeholder: e.placeholder, type: String(e.type || ''), value };
      });
    } else {
      const rows = parseCsv(src);
      const head = (rows.shift() || []).map(h => h.trim().toLowerCase());
      const pi = head.indexOf('placeholder');
      const vi = head.indexOf('original') !== -1 ? head.indexOf('original') : head.indexOf('value');
      const ti = head.indexOf('type');
      if (pi === -1 || vi === -1) throw new Error('not a mapping: CSV needs "placeholder" and "original" columns');
      entries = rows.map(r => ({ placeholder: r[pi] || '', type: ti === -1 ? '' : (r[ti] || ''), value: r[vi] || '' }));
    }
    entries = entries.filter(e => e.placeholder);
    if (!entries.length) throw new Error('mapping is empty');
    return entries;
  }

  // Guesses the placeholder template ("<{TYPE}_{N}>") from mapping entries, to spot unknown placeholders.
  function inferTemplates(entries) {
    const out = new Set();
    for (const e of entries) {
      const i = e.type ? e.placeholder.indexOf(e.type) : -1;
      if (i === -1) continue;
      const rest = e.placeholder.slice(i + e.type.length);
      const m = rest.match(/^(.*?)(\d+)(\D*)$/);
      if (m) out.add(e.placeholder.slice(0, i) + '{TYPE}' + m[1] + '{N}' + m[3]);
    }
    return Array.from(out);
  }

  /*
   * Puts the original values back in place of placeholders.
   *   Redacted.restore(text, entries) -> {
   *     text,        restored text
   *     count,       number of replacements
   *     used,        [{placeholder, value, count}] mapping entries that occurred
   *     unresolved,  placeholder-like tokens with no mapping entry (e.g. from another file's mapping)
   *   }
   * `entries` is [{placeholder, value, type?}], e.g. from parseMapping() or redact().mapping.
   */
  function restore(text, entries) {
    return restorer(entries)(text);
  }

  // restore() with the regexes built once, for restoring many pieces with one mapping.
  function restorer(entries) {
    const byPh = new Map();
    for (const e of entries || []) if (e.placeholder && !byPh.has(e.placeholder)) byPh.set(e.placeholder, e);
    // Longest first so <IP_12> wins over <IP_1>; word-char edges must not touch other word chars.
    const alts = Array.from(byPh.keys()).sort((a, b) => b.length - a.length).map(p =>
      (/^\w/.test(p) ? '(?<!\\w)' : '') + escapeRegExp(p) + (/\w$/.test(p) ? '(?!\\w)' : ''));
    const re = byPh.size ? new RegExp(alts.join('|'), 'g') : null;
    const unknown = inferTemplates(Array.from(byPh.values())).map(t => {
      const reSrc = escapeRegExp(t).replace(escapeRegExp('{TYPE}'), '[A-Z][A-Z0-9_]*').replace(escapeRegExp('{N}'), '\\d+');
      return new RegExp((/^\w/.test(t) ? '(?<!\\w)' : '') + reSrc + (/\w$/.test(t) ? '(?!\\w)' : ''), 'g');
    });
    return text => {
      const src = String(text || '');
      const used = new Map();
      let count = 0;
      let out = src;
      if (re && src) {
        re.lastIndex = 0;
        out = src.replace(re, ph => {
          const e = byPh.get(ph);
          count++;
          const u = used.get(ph) || used.set(ph, { placeholder: ph, value: e.value, count: 0 }).get(ph);
          u.count++;
          return e.value;
        });
      }
      const unresolved = new Set();
      for (const u of unknown) for (const m of src.matchAll(u)) if (!byPh.has(m[0])) unresolved.add(m[0]);
      return { text: out, count, used: Array.from(used.values()), unresolved: Array.from(unresolved) };
    };
  }

  // ---------------------------------------------------------------- filenames

  function tagFilename(name, tag, fallback) {
    const n = (name || '').trim();
    if (!n) return fallback;
    const compound = n.match(/^(.+?)(\.tar\.(?:gz|bz2|xz|zst))$/i);
    if (compound) return compound[1] + tag + compound[2];
    const dot = n.lastIndexOf('.');
    if (dot <= 0) return n + tag;
    return n.slice(0, dot) + tag + n.slice(dot);
  }

  // app.log -> app.redacted.log, a.tar.gz -> a.redacted.tar.gz, Dockerfile -> Dockerfile.redacted
  function redactedFilename(name) {
    return tagFilename(name, '.redacted', 'snippet.redacted.txt');
  }

  // app.redacted.log -> app.restored.log, notes.txt -> notes.restored.txt
  function restoredFilename(name) {
    const n = (name || '').trim();
    if (/\.redacted(?=\.|$)/.test(n)) return n.replace(/\.redacted(?=\.|$)/, '.restored');
    return tagFilename(n, '.restored', 'snippet.restored.txt');
  }

  R.DEFAULT_TEMPLATE = DEFAULT_TEMPLATE;
  R.DEFAULT_ALLOWLIST = DEFAULT_ALLOWLIST;
  R.redact = redact;
  R.engine = { prepare, detect, resolve, addKnown, mergeKnown, propagationMatcher, numberer, entryKey };
  R.restore = restore;
  R.restorer = restorer;
  R.parseMapping = parseMapping;
  R.redactedFilename = redactedFilename;
  R.restoredFilename = restoredFilename;
  R.escapeRegExp = escapeRegExp;
})(window.Redacted = window.Redacted || {});
