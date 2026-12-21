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

  // ---------------------------------------------------------------- one window
  // Detection (and in the writing pass, propagation) for one window, given the spans carried over
  // from the previous window. Returns the accepted spans with absolute offsets, sorted by start.
  // job: {text, winStart, ownedFrom, ownedTo, write}
  function runWindow(ctx, matcher, job, carry) {
    const E = R.engine;
    const { text, winStart } = job;
    const occupied = new Uint8Array(text.length);
    for (const c of carry) {
      const a = Math.max(c.start, winStart) - winStart;
      const b = Math.min(c.end - winStart, text.length);
      if (b > a) occupied.fill(1, a, b);
    }
    const accepted = [];
    E.resolve(E.detect(ctx, text), occupied, accepted);
    if (job.write && matcher) {
      const extra = [];
      matcher.find(text, extra);
      E.resolve(extra.filter(ctx.keep), occupied, accepted);
    }
    for (const c of accepted) {
      c.start += winStart;
      c.end += winStart;
    }
    return accepted.sort((a, b) => a.start - b.start);
  }

  const ownedOf = (accepted, job) => accepted.filter(c => c.start >= job.ownedFrom && c.start < job.ownedTo);

  // ---------------------------------------------------------------- ordered state
  // What has to happen window by window, in order: carried spans, remembered values, numbering
  // and output. Shared by create() (one thread) and coordinator() (windows run in workers).
  function ordered(options, sizes) {
    const E = R.engine;
    const size = Object.assign({}, DEFAULTS, sizes);
    if (!(size.overlap < size.window)) throw new Error('overlap must be smaller than window');
    const ctx = E.prepare(options);
    const passes = ctx.propagate ? 2 : 1;
    const known = new Map();
    const num = E.numberer(ctx.template, own);
    const counts = {};
    const onSpan = options && options.onSpan;
    const st = {
      ctx, size, passes, known, num, counts,
      pass: 0,
      carry: [],     // accepted spans near the end of the previous window: they block overlapping
                     // candidates in the next window's context
      skipUntil: 0,  // output already covers the original text up to here
      outLen: 0,     // characters written so far
      begin() {
        if (st.pass >= passes) throw new Error('all passes done');
        st.pass++;
        st.carry = [];
        st.skipUntil = 0;
        st.outLen = 0;
      },
      get last() { return st.pass === passes; },
      // Takes a window's accepted spans; returns its output ('' before the last pass).
      // knownEntries: the window's remembered values when a worker computed them (else from owned).
      consume(job, accepted, knownEntries) {
        const owned = ownedOf(accepted, job);
        const reach = job.ownedTo - size.overlap; // the next window's context starts at or after this
        st.carry = st.carry.filter(c => c.end > reach);
        for (const c of owned) if (c.end > reach) st.carry.push(c);
        if (!st.last) {
          if (knownEntries) E.mergeKnown(known, knownEntries, own);
          else E.addKnown(ctx, known, owned, own);
          return '';
        }
        const { text, winStart, ownedFrom, ownedTo } = job;
        let out = '';
        let pos = Math.max(ownedFrom, st.skipUntil);
        for (const c of owned) {
          if (c.value === undefined) c.value = text.slice(c.start - winStart, c.end - winStart);
          const i = num.entry(c);
          const placeholder = num.placeholder(i);
          counts[c.ruleId] = (counts[c.ruleId] || 0) + 1;
          out += text.slice(pos - winStart, c.start - winStart);
          if (onSpan) onSpan({ origStart: c.start, origEnd: c.end, redStart: st.outLen + out.length, redEnd: st.outLen + out.length + placeholder.length, type: c.type, value: c.value, placeholder, ruleId: c.ruleId, entry: i });
          out += placeholder;
          pos = c.end;
        }
        if (pos < ownedTo) {
          out += text.slice(pos - winStart, ownedTo - winStart);
          pos = ownedTo;
        }
        st.skipUntil = pos;
        st.outLen += out.length;
        return out;
      },
      api: {
        passes,
        errors: ctx.errors,
        counts,
        get pass() { return st.pass; },
        get mappingSize() { return num.size; },
        mapping: i => num.get(i),
        mappingObjects: () => num.toObjects(),
      },
    };
    return st;
  }

  // ---------------------------------------------------------------- one thread
  function create(options, sizes) {
    const st = ordered(options, sizes);
    let matcher = null;
    let w = null;
    const process = (text, winStart, ownedFrom, ownedTo) => {
      const job = { text, winStart, ownedFrom, ownedTo, write: st.last };
      return st.consume(job, runWindow(st.ctx, st.last ? matcher : null, job, st.carry));
    };
    return Object.assign(st.api, {
      begin() {
        st.begin();
        if (st.last && st.ctx.propagate && st.known.size) matcher = R.engine.propagationMatcher(st.known);
        w = windows(st.size.window, st.size.overlap, process);
      },
      write(chunk) { return w.write(chunk); },
      end() { return w.end(); },
    });
  }

  // ---------------------------------------------------------------- several threads
  /*
   * Windows can be computed in parallel: each one only needs its own text, plus (in the writing
   * pass) the values remembered in pass 1. What depends on the previous window is replayed in
   * order on the coordinating thread.
   *
   *   Coordinating thread                          Each worker
   *   const c = coordinator(options, sizes)        const w = windowWorker(options)
   *   for each pass: c.begin()
   *     if (c.needsKnown()) send c.knownEntries() -> w.setKnown(entries)
   *     jobs = c.write(chunk) ... c.end()           result = w.run(job)        (any order)
   *     for each job, in order:
   *       r = c.accept(job, result)
   *       if (r.rerun) result = w.run(job, r.rerun), r = c.accept(job, result, true)
   *       out(r.output)
   *
   * Results are plain data, cheap to pass between threads: the accepted spans as one Float64Array
   * (offsets can pass 2^32 in huge files) and, in the writing pass, the window's distinct values,
   * so the coordinator numbers each value once per window instead of once per occurrence.
   */
  const F = 4; // per span: start, end, rule index, value index (writing pass, owned spans; else -1)

  function coordinator(options, sizes) {
    const st = ordered(options, sizes);
    let w = null;
    let jobs = [];
    let seq = 0;
    const collect = (text, winStart, ownedFrom, ownedTo) => {
      jobs.push({ seq: seq++, text, winStart, ownedFrom, ownedTo, write: st.last });
      return '';
    };
    const take = () => { const j = jobs; jobs = []; return j; };
    return Object.assign(st.api, {
      begin() {
        st.begin();
        seq = 0;
        w = windows(st.size.window, st.size.overlap, collect);
      },
      needsKnown: () => st.last && st.ctx.propagate,
      knownEntries() {
        const out = [];
        for (const [key, k] of st.known) out.push([key, k.type, k.ci, k.priority]);
        return out;
      },
      write(chunk) { w.write(chunk); return take(); },
      end() { w.end(); return take(); },
      // Results must be accepted in job order. {rerun: carry} asks for the job to be run again
      // with these carried spans; pass that result with exact = true.
      accept(job, result, exact) {
        const f = result.spans;
        const n = f.length / F;
        if (!exact && !carryAgreesPacked(st.carry, f, job, st.size.overlap)) return { rerun: st.carry.map(c => ({ start: c.start, end: c.end })) };
        const lo = lowerBound(f, n, job.ownedFrom);
        const hi = lowerBound(f, n, job.ownedTo);
        const reach = job.ownedTo - st.size.overlap;
        st.carry = st.carry.filter(c => c.end > reach);
        for (let i = lo; i < hi; i++) if (f[i * F + 1] > reach) st.carry.push({ start: f[i * F], end: f[i * F + 1] });
        if (!st.last) {
          E().mergeKnown(st.known, result.known, own);
          return { output: '' };
        }
        // Number the window's distinct values in order of first appearance, then write.
        const { text, winStart, ownedTo } = job;
        const u = result.values;
        const placeholders = new Array(u.keys.length);
        for (let k = 0; k < u.keys.length; k++) {
          const a = u.first[k * 2] - winStart;
          placeholders[k] = st.num.placeholder(st.num.add(u.keys[k], u.types[k], text.slice(a, a + u.first[k * 2 + 1]), u.counts[k]));
        }
        for (const [rule, count] of result.ruleCounts) st.counts[rule] = (st.counts[rule] || 0) + count;
        let out = '';
        let pos = Math.max(job.ownedFrom, st.skipUntil);
        for (let i = lo; i < hi; i++) {
          out += text.slice(pos - winStart, f[i * F] - winStart) + placeholders[f[i * F + 3]];
          pos = f[i * F + 1];
        }
        if (pos < ownedTo) {
          out += text.slice(pos - winStart, ownedTo - winStart);
          pos = ownedTo;
        }
        st.skipUntil = pos;
        st.outLen += out.length;
        return { output: out };
      },
    });
  }
  const E = () => R.engine;

  // First span index whose start is >= x (spans sorted by start).
  function lowerBound(f, n, x) {
    let lo = 0;
    let hi = n;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (f[mid * F] < x) lo = mid + 1; else hi = mid;
    }
    return lo;
  }

  /*
   * Whether a window computed without the previous window's carried spans came out as if it had
   * them. Resolution is greedy, so a carried span that the window accepted on its own blocks the
   * same candidates either way; a carried span cut off by the window's start changes nothing if
   * the window accepted nothing in the part it can see. Otherwise the window must be redone.
   * Like the stream itself, this assumes no match is longer than half the overlap: then a carried
   * span that ends more than that before the window's own text cannot affect it, and is skipped.
   */
  function carryAgreesPacked(carry, f, job, overlap) {
    const n = f.length / F;
    for (const c of carry) {
      if (c.end <= job.ownedFrom - overlap / 2) continue;
      if (c.start >= job.winStart) {
        const i = lowerBound(f, n, c.start);
        let found = false;
        for (let k = i; k < n && f[k * F] === c.start; k++) if (f[k * F + 1] === c.end) { found = true; break; }
        if (!found) return false;
      } else if (c.end > job.winStart) {
        // anything accepted in the part of c the window can see?
        for (let k = 0; k < n && f[k * F] < c.end; k++) if (f[k * F + 1] > job.winStart) return false;
      }
    }
    return true;
  }

  function windowWorker(options) {
    const ctx = E().prepare(options);
    let matcher = null;
    return {
      errors: ctx.errors,
      setKnown(entries) {
        const known = new Map();
        E().mergeKnown(known, entries);
        matcher = known.size ? E().propagationMatcher(known) : null;
      },
      run(job, carry) {
        const accepted = runWindow(ctx, job.write ? matcher : null, job, carry || []);
        const rules = [];
        const ruleOf = new Map();
        const f = new Float64Array(accepted.length * F);
        const result = { spans: f, rules };
        let values = null;
        let valueOf = null;
        if (job.write) {
          values = { keys: [], types: [], first: [], counts: [] };
          valueOf = new Map();
          result.values = values;
        }
        const ruleCounts = new Map(); // in order of first appearance, like the one-thread engine
        accepted.forEach((c, i) => {
          let r = ruleOf.get(c.ruleId);
          if (r === undefined) { r = rules.length; rules.push(c.ruleId); ruleOf.set(c.ruleId, r); }
          let v = -1;
          if (job.write && c.start >= job.ownedFrom && c.start < job.ownedTo) {
            const key = E().entryKey(c);
            v = valueOf.get(key);
            if (v === undefined) {
              v = values.keys.length;
              valueOf.set(key, v);
              values.keys.push(key);
              values.types.push(c.type);
              values.first.push(c.start, c.end - c.start);
              values.counts.push(0);
            }
            values.counts[v]++;
            ruleCounts.set(c.ruleId, (ruleCounts.get(c.ruleId) || 0) + 1);
          }
          f[i * F] = c.start;
          f[i * F + 1] = c.end;
          f[i * F + 2] = r;
          f[i * F + 3] = v;
        });
        if (job.write) result.ruleCounts = Array.from(ruleCounts);
        if (!job.write) {
          const local = new Map();
          E().addKnown(ctx, local, ownedOf(accepted, job));
          result.known = [];
          for (const [key, k] of local) result.known.push([key, k.type, k.ci, k.priority]);
        }
        return result;
      },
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

  R.stream = { create, redactText, coordinator, windowWorker, DEFAULTS };
})(window.Redacted = window.Redacted || {});
