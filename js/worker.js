/*
 * Runs redaction and restore off the main thread, so the page stays responsive on large files.
 * Messages: {id, op: 'redact', text, options} -> {id, ok, result}  (options.ruleIds instead of rule objects)
 *           {id, op: 'restore', text, entries} -> {id, ok, result}  (entries may be packed)
 * Redact results come with compact spans, a line index and a packed mapping (see render.js).
 * Like the page, the worker makes no network connections; it only receives text from the page.
 */
self.window = self;
importScripts('rules.js', 'redactor.js', 'render.js');

(function (R) {
  'use strict';

  self.onmessage = e => {
    const msg = e.data;
    try {
      if (msg.op === 'redact') {
        const ids = new Set(msg.options.ruleIds);
        const opts = Object.assign({}, msg.options, { rules: R.rules.filter(r => ids.has(r.id)) });
        const result = R.render.compact(R.redact(msg.text, opts));
        result.index = R.render.lineIndex(msg.text, result);
        result.mapping = R.render.packMapping(result.mapping);
        const s = result.spans;
        const x = result.index;
        const buffers = [s.origStart, s.origEnd, s.redStart, s.redEnd, s.entry, s.rule, x.starts, x.first, x.redNo, x.oLen, x.rLen, x.marks,
          result.mapping.typeIdx, result.mapping.counts, result.mapping.valueEnd, result.mapping.placeholderEnd].map(a => a.buffer);
        self.postMessage({ id: msg.id, ok: true, result }, buffers);
      } else if (msg.op === 'restore') {
        self.postMessage({ id: msg.id, ok: true, result: R.restore(msg.text, R.render.mapping.objects(msg.entries)) });
      } else {
        throw new Error('unknown op ' + msg.op);
      }
    } catch (err) {
      self.postMessage({ id: msg.id, ok: false, error: String((err && err.message) || err) });
    }
  };

  self.postMessage({ ready: true });
})(self.Redacted);
