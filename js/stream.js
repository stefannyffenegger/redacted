/*
 * Streaming redaction for files too large to hold as one string. Text is fed in chunks of any
 * size and processed in windows of about `window` characters, cut at line ends where possible.
 * Each window also sees `overlap` characters of context on both sides, so matches that span a
 * window edge (a PEM key, a Kubernetes env secret over two lines) are found; a window keeps only
 * the matches that start inside it.
 *
 * With propagation on, a file is read twice, like redact() works on the whole text:
 *   pass 1  detect values (rules, terms) and remember them
 *   pass 2  detect again, find every other occurrence of the remembered values, number the
 *           placeholders in order of first appearance and write the output
 * With propagation off, one pass is enough.
 *
 *   const s = Redacted.stream.create(options)   // options as for redact()
 *   for (let pass = 1; pass <= s.passes; pass++) {
 *     s.begin();
 *     for (const chunk of chunks) out(s.write(chunk));   // '' until the last pass
 *     out(s.end());
 *   }
 *   s.mappingSize, s.mapping(i) -> {type, value, placeholder, count}, s.counts, s.errors
 *
 * Output equals redact(wholeText, options) as long as `overlap` is at least twice the longest
 * match (two overlapping candidates must both fit in a window). The default 64K characters
 * covers PEM keys and anything a log line holds; a single line longer than that may differ.
 * No DOM access: runs in a worker and in Node.
 */
(function (R) {
  'use strict';

  const DEFAULTS = { window: 4 << 20, overlap: 64 << 10 };

  // A slice of a window can keep the whole window alive (engines share the memory). Values that
  // are kept for the rest of the file are copied, so each window can be freed once it is done.
  const own = s => (s.length < 13 ? s : JSON.parse(JSON.stringify(s)));

  // Cuts the stream into windows and calls process(text, winStart, ownedFrom, ownedTo) for each.
  // Offsets are absolute; text covers [winStart, ownedTo + overlap) and the window owns [ownedFrom, ownedTo).
  function windows(size, overlap, process) {
    let buf = '';
    let bufStart = 0;
    let ownedFrom = 0;
    let done = false;

    function next(final) {
      let out = '';
      for (;;) {
        const bufEnd = bufStart + buf.length;
        if (final ? done : bufEnd - ownedFrom < size + overlap) break;
        let ownedTo;
        if (final && bufEnd - ownedFrom <= size + overlap) {
          ownedTo = bufEnd;
          done = true;
        } else {
          ownedTo = ownedFrom + size;
          const nl = buf.indexOf('\n', ownedTo - bufStart);
          if (nl !== -1 && bufStart + nl + 1 <= bufEnd - overlap) ownedTo = bufStart + nl + 1;
        }
        // The context may start mid-line: a match that starts at the cut would have to be longer
        // than `overlap` to reach the window, so it never changes what the window keeps.
        const winStart = Math.max(bufStart, ownedFrom - overlap);
        const winEnd = Math.min(bufEnd, ownedTo + overlap);
        out += process(buf.slice(winStart - bufStart, winEnd - bufStart), winStart, ownedFrom, ownedTo);
        ownedFrom = ownedTo;
        const keep = Math.max(bufStart, ownedFrom - overlap);
        buf = buf.slice(keep - bufStart);
        bufStart = keep;
      }
      return out;
    }

    return {
      write(chunk) { buf += chunk; return next(false); },
      end() { return next(true); },
    };
  }

  function create(options, sizes) {
    const E = R.engine;
    const size = Object.assign({}, DEFAULTS, sizes);
    if (!(size.overlap < size.window)) throw new Error('overlap must be smaller than window');
    const ctx = E.prepare(options);
    const passes = ctx.propagate ? 2 : 1;
    const known = new Map();
    const num = E.numberer(ctx.template, own);
    const counts = {};
    let pass = 0;
    let matcher = null;
    let w = null;
    let carry = [];     // accepted spans (absolute) near the end of the previous window: they block
                        // overlapping candidates in the next window's context
    let skipUntil = 0;  // output already covers the original text up to here
    let outLen = 0;     // characters written so far
    const onSpan = options && options.onSpan;

    function process(text, winStart, ownedFrom, ownedTo) {
      const last = pass === passes;
      const occupied = new Uint8Array(text.length);
      for (const c of carry) {
        const a = Math.max(c.start, winStart) - winStart;
        const b = Math.min(c.end - winStart, text.length);
        if (b > a) occupied.fill(1, a, b);
      }
      const accepted = [];
      E.resolve(E.detect(ctx, text), occupied, accepted);
      if (last && matcher) {
        const extra = [];
        matcher.find(text, extra);
        E.resolve(extra.filter(ctx.keep), occupied, accepted);
      }
      const from = ownedFrom - winStart;
      const to = ownedTo - winStart;
      const owned = accepted.filter(c => c.start >= from && c.start < to).sort((a, b) => a.start - b.start);
      const reach = ownedTo - size.overlap; // the next window's context starts at or after this
      carry = carry.filter(c => c.end > reach);
      for (const c of owned) {
        c.start += winStart;
        c.end += winStart;
        if (c.end > reach) carry.push(c);
      }
      if (!last) {
        E.addKnown(ctx, known, owned, own);
        return '';
      }
      let out = '';
      let pos = Math.max(ownedFrom, skipUntil);
      for (const c of owned) {
        const i = num.entry(c);
        const placeholder = num.placeholder(i);
        counts[c.ruleId] = (counts[c.ruleId] || 0) + 1;
        out += text.slice(pos - winStart, c.start - winStart);
        if (onSpan) onSpan({ origStart: c.start, origEnd: c.end, redStart: outLen + out.length, redEnd: outLen + out.length + placeholder.length, type: c.type, value: c.value, placeholder, ruleId: c.ruleId, entry: i });
        out += placeholder;
        pos = c.end;
      }
      if (pos < ownedTo) {
        out += text.slice(pos - winStart, to);
        pos = ownedTo;
      }
      skipUntil = pos;
      outLen += out.length;
      return out;
    }

    return {
      passes,
      errors: ctx.errors,
      counts,
      get pass() { return pass; },
      get mappingSize() { return num.size; },
      mapping: i => num.get(i),
      mappingObjects: () => num.toObjects(),
      begin() {
        if (pass >= passes) throw new Error('all passes done');
        pass++;
        if (pass === passes && ctx.propagate && known.size) matcher = E.propagationMatcher(known);
        carry = [];
        skipUntil = 0;
        outLen = 0;
        w = windows(size.window, size.overlap, process);
      },
      write(chunk) { return w.write(chunk); },
      end() { return w.end(); },
    };
  }

  // Convenience for tests and small inputs: streams `text` in chunks of `chunk` characters.
  function redactText(text, options, sizes, chunk) {
    const s = create(options, sizes);
    let out = '';
    const step = chunk || 1 << 20;
    for (let p = 1; p <= s.passes; p++) {
      s.begin();
      for (let i = 0; i < text.length; i += step) out += s.write(text.slice(i, i + step));
      out += s.end();
      if (p < s.passes) out = '';
    }
    return { text: out, mapping: s.mappingObjects(), counts: s.counts, errors: s.errors };
  }

  R.stream = { create, redactText, DEFAULTS };
})(window.Redacted = window.Redacted || {});
