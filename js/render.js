/*
 * Side-by-side rendering. One grid row per ORIGINAL line, so both columns
 * stay aligned and scroll together. When a multi-line match (e.g. a PEM key)
 * collapses into one placeholder, the following rows on the redacted side
 * are marked as continuations and have no line number.
 *
 * Large documents are rendered a window of rows at a time (see app.js), so
 * the work is split up:
 *   compact(result)               spans as typed arrays (small, cheap to send from a worker)
 *   lineIndex(original, result)   per-line offsets, first span, redacted line number, lengths
 *   rows(original, result, index, from, to, cap)   HTML for lines [from, to)
 *   sideBySide(original, result)  HTML for every line (small documents, tests)
 *
 * No DOM access: this file also runs in the worker.
 */
(function (R) {
  'use strict';

  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ESC[c]);
  }

  const SLOTS = {
    IP: 0, IPV6: 0, MAC: 1, HOST: 2, EMAIL: 3, USER: 3,
    SECRET: 4, TOKEN: 4, AWS_KEY: 4, PRIVATE_KEY: 4, CREDENTIAL: 4,
    UUID: 5, HASH: 5, CARD: 6,
  };
  function slotFor(type) {
    if (type in SLOTS) return SLOTS[type];
    let h = 0;
    for (const c of type) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return h % 8;
  }

  /*
   * The mapping is either an array of {type, value, placeholder, count} (redact()) or packed:
   * {packed: true, types, typeIdx, counts, values, valueEnd, placeholders, placeholderEnd} where
   * values/placeholders are all entries joined into one string and *End the offset after each.
   * Packed is what the worker sends: copying a million objects (or strings) between threads
   * blocks the page for about a second, two strings and a few typed arrays take milliseconds.
   */
  function packMapping(mapping) {
    if (mapping.packed) return mapping;
    const n = mapping.length;
    const types = [];
    const typeOf = new Map();
    const typeIdx = new Uint16Array(n);
    const counts = new Uint32Array(n);
    const valueEnd = new Uint32Array(n);
    const placeholderEnd = new Uint32Array(n);
    const values = [];
    const placeholders = [];
    let v = 0;
    let ph = 0;
    for (let i = 0; i < n; i++) {
      const m = mapping[i];
      let t = typeOf.get(m.type);
      if (t === undefined) { t = types.length; types.push(m.type); typeOf.set(m.type, t); }
      typeIdx[i] = t;
      counts[i] = m.count;
      values.push(m.value);
      placeholders.push(m.placeholder);
      valueEnd[i] = v += m.value.length;
      placeholderEnd[i] = ph += m.placeholder.length;
    }
    return { packed: true, types, typeIdx, counts, values: values.join(''), valueEnd, placeholders: placeholders.join(''), placeholderEnd };
  }
  const M = {
    size: m => (m.packed ? m.valueEnd.length : m.length),
    type: (m, i) => (m.packed ? m.types[m.typeIdx[i]] : m[i].type),
    value: (m, i) => (m.packed ? m.values.slice(i ? m.valueEnd[i - 1] : 0, m.valueEnd[i]) : m[i].value),
    placeholder: (m, i) => (m.packed ? m.placeholders.slice(i ? m.placeholderEnd[i - 1] : 0, m.placeholderEnd[i]) : m[i].placeholder),
    count: (m, i) => (m.packed ? m.counts[i] : m[i].count),
    get: (m, i) => (m.packed ? { type: M.type(m, i), value: M.value(m, i), placeholder: M.placeholder(m, i), count: m.counts[i] } : m[i]),
    objects(m) {
      if (!m.packed) return m;
      const out = new Array(M.size(m));
      for (let i = 0; i < out.length; i++) out[i] = M.get(m, i);
      return out;
    },
  };

  // Text in the "more" marker of a truncated line; app.js counts it when estimating row heights.
  const MORE_CHARS = 32;

  /*
   * Spans as parallel typed arrays instead of one object each. type and placeholder come from
   * mapping[entry]; the value is original.slice(origStart, origEnd). Already compact: returned as is.
   */
  function compact(result) {
    if (!Array.isArray(result.spans)) return result;
    const list = result.spans;
    const n = list.length;
    const entryOf = new Map();
    for (let i = 0; i < M.size(result.mapping); i++) entryOf.set(M.placeholder(result.mapping, i), i);
    const ruleIds = [];
    const ruleOf = new Map();
    const s = {
      length: n,
      origStart: new Uint32Array(n), origEnd: new Uint32Array(n),
      redStart: new Uint32Array(n), redEnd: new Uint32Array(n),
      entry: new Uint32Array(n), rule: new Uint16Array(n), ruleIds,
    };
    for (let i = 0; i < n; i++) {
      const x = list[i];
      s.origStart[i] = x.origStart; s.origEnd[i] = x.origEnd;
      s.redStart[i] = x.redStart; s.redEnd[i] = x.redEnd;
      s.entry[i] = entryOf.get(x.placeholder);
      let r = ruleOf.get(x.ruleId);
      if (r === undefined) { r = ruleIds.length; ruleIds.push(x.ruleId); ruleOf.set(x.ruleId, r); }
      s.rule[i] = r;
    }
    return Object.assign({}, result, { spans: s });
  }

  // Span i as an object {origStart, origEnd, redStart, redEnd, type, value, placeholder, ruleId}.
  function span(original, result, i) {
    const s = result.spans;
    if (Array.isArray(s)) return s[i] || null;
    if (!(i >= 0 && i < s.length)) return null;
    const e = s.entry[i];
    return {
      origStart: s.origStart[i], origEnd: s.origEnd[i], redStart: s.redStart[i], redEnd: s.redEnd[i],
      type: M.type(result.mapping, e), value: original.slice(s.origStart[i], s.origEnd[i]), placeholder: M.placeholder(result.mapping, e), ruleId: s.ruleIds[s.rule[i]],
    };
  }

  /*
   * Splits the original line [lineStart, nl) into the pieces of both columns, as flat triples:
   *   o: [a, b, k]  original text a..b, highlighted as span k (k = -1: plain)
   *   r: [a, b, -1] original text a..b, or [0, 0, k] the placeholder of span k
   * j is the first span that may touch the line.
   */
  function lineParts(original, s, lineStart, nl, j) {
    const lineEnd = nl > lineStart && original.charCodeAt(nl - 1) === 13 ? nl - 1 : nl; // hide \r of CRLF
    const o = [];
    const r = [];
    let oPos = lineStart;
    let rPos = lineStart;
    let changed = false;
    for (let k = j; k < s.length && s.origStart[k] <= nl; k++) {
      const s0 = s.origStart[k];
      const s1 = s.origEnd[k];
      if (s1 <= lineStart && s0 < lineStart) continue;
      changed = true;
      if (s0 < lineEnd && s1 > lineStart) {
        const a = Math.max(s0, lineStart);
        const b = Math.min(s1, lineEnd);
        if (a > oPos) o.push(oPos, a, -1);
        o.push(a, b, k);
        oPos = b;
      }
      if (s0 >= lineStart) {
        const e = Math.min(s0, lineEnd);
        if (e > rPos) r.push(rPos, e, -1);
        r.push(0, 0, k);
      }
      rPos = Math.max(rPos, Math.min(s1, lineEnd));
    }
    if (lineEnd > oPos) o.push(oPos, lineEnd, -1);
    if (lineEnd > rPos) r.push(rPos, lineEnd, -1);
    return { o, r, changed, lineEnd };
  }

  function partsLength(parts, red, mapping, s) {
    let n = 0;
    for (let i = 0; i < parts.length; i += 3) {
      n += red && parts[i + 2] >= 0 ? M.placeholder(mapping, s.entry[parts[i + 2]]).length : parts[i + 1] - parts[i];
    }
    return n;
  }
  function partsMarks(parts) {
    let n = 0;
    for (let i = 2; i < parts.length; i += 3) if (parts[i] >= 0) n++;
    return n;
  }

  /*
   * Per-line data for windowed rendering, one entry per original line:
   *   starts[i]  offset of line i (starts[count] = length + 1)
   *   first[i]   first span that may touch line i
   *   redNo[i]   line number on the redacted side, 0 for a continuation row
   *   oLen[i], rLen[i]  characters shown in each column (for row-height estimates)
   *   marks[i]   highlights in the wider of the two columns (they add padding)
   * `result` must be compact().
   */
  function lineIndex(original, result) {
    const s = result.spans;
    const mapping = result.mapping;
    const len = original.length;
    let count = 1;
    for (let p = original.indexOf('\n'); p !== -1; p = original.indexOf('\n', p + 1)) count++;
    const starts = new Uint32Array(count + 1);
    const first = new Uint32Array(count);
    const redNo = new Uint32Array(count);
    const oLen = new Uint32Array(count);
    const rLen = new Uint32Array(count);
    const marks = new Uint16Array(count);
    let lineStart = 0;
    let j = 0;
    let rn = 0;
    for (let i = 0; i < count; i++) {
      let nl = original.indexOf('\n', lineStart);
      if (nl === -1) nl = len;
      starts[i] = lineStart;
      // Skip spans that ended before this line (keep one that swallowed the previous newline).
      while (j < s.length && s.origEnd[j] < lineStart) j++;
      first[i] = j;
      const continuation = lineStart > 0 && j < s.length && s.origStart[j] <= lineStart - 1;
      redNo[i] = continuation ? 0 : ++rn;
      if (j >= s.length || s.origStart[j] > nl) {
        const lineEnd = nl > lineStart && original.charCodeAt(nl - 1) === 13 ? nl - 1 : nl;
        oLen[i] = rLen[i] = lineEnd - lineStart;
      } else {
        const p = lineParts(original, s, lineStart, nl, j);
        oLen[i] = partsLength(p.o, false, mapping, s);
        rLen[i] = partsLength(p.r, true, mapping, s);
        marks[i] = Math.min(65535, Math.max(partsMarks(p.o), partsMarks(p.r)));
      }
      lineStart = nl + 1;
    }
    starts[count] = len + 1;
    return { count, starts, first, redNo, oLen, rLen, marks };
  }

  function mark(cls, k, type, inner) {
    return `<mark class="hl p${slotFor(type)} ${cls}" data-i="${k}">${inner}</mark>`;
  }

  // HTML of one column; with a cap, text past `cap` characters is cut and replaced by a marker.
  function column(original, result, parts, red, cap) {
    const s = result.spans;
    const mapping = result.mapping;
    let html = '';
    let used = 0;
    let cut = 0;
    for (let i = 0; i < parts.length; i += 3) {
      const k = parts[i + 2];
      let text = red && k >= 0 ? M.placeholder(mapping, s.entry[k]) : null;
      const len = text !== null ? text.length : parts[i + 1] - parts[i];
      if (cap && used + len > cap) {
        const room = Math.max(0, cap - used);
        cut += len - room;
        if (!room) continue;
        text = text !== null ? text.slice(0, room) : original.slice(parts[i], parts[i] + room);
      } else if (text === null) {
        text = original.slice(parts[i], parts[i + 1]);
      }
      used += text.length;
      html += k >= 0 ? mark(red ? 'r' : 'o', k, M.type(mapping, s.entry[k]), escapeHtml(text)) : escapeHtml(text);
    }
    if (cut) html += `<span class="more">… ${cut.toLocaleString('en')} more characters</span>`;
    return html;
  }

  // HTML rows for lines [from, to). cap (optional) limits the characters shown per column.
  function rows(original, result, index, from, to, cap) {
    const s = result.spans;
    let html = '';
    for (let i = from; i < to; i++) {
      const lineStart = index.starts[i];
      const nl = index.starts[i + 1] - 1;
      const p = lineParts(original, s, lineStart, nl, index.first[i]);
      const continuation = index.redNo[i] === 0;
      html +=
        `<div class="row${p.changed ? ' changed' : ''}${continuation ? ' cont' : ''}">` +
        `<span class="ln">${i + 1}</span><span class="o">${column(original, result, p.o, false, cap)}</span>` +
        `<span class="ln">${continuation ? '' : index.redNo[i]}</span><span class="r">${column(original, result, p.r, true, cap)}</span></div>`;
    }
    return html;
  }

  function sideBySide(original, result) {
    const r = compact(result);
    const index = lineIndex(original, r);
    return rows(original, r, index, 0, index.count);
  }

  R.render = { escapeHtml, sideBySide, slotFor, compact, span, lineIndex, rows, packMapping, mapping: M, MORE_CHARS };
})(window.Redacted = window.Redacted || {});
