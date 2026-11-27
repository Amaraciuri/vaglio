'use strict';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const rank = (s) => SEVERITIES.indexOf(s);

function downgrade(sev) {
  const i = rank(sev);
  return SEVERITIES[Math.min(i + 1, SEVERITIES.indexOf('low'))];
}

// Wraps a file with helpers for line numbers and short, single-line excerpts.
// Rules register the exact position of every secret they find (redact), and excerpts
// are only built after all rules have run, so no excerpt can show a secret found by another rule.
function makeFile(f) {
  let starts = null;
  const redactions = [];

  const lineAt = (offset) => {
    if (!starts) {
      starts = [0];
      for (let i = f.text.indexOf('\n'); i !== -1; i = f.text.indexOf('\n', i + 1)) starts.push(i + 1);
    }
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };

  const redact = (start, end, label) => redactions.push({ start, end, label });

  const slice = (from, to) => {
    let out = '';
    let pos = from;
    const hits = redactions.filter((r) => r.end > from && r.start < to).sort((a, b) => a.start - b.start);
    for (const r of hits) {
      if (r.end <= pos) continue;
      if (r.start > pos) out += f.text.slice(pos, r.start);
      out += r.label;
      pos = r.end;
    }
    if (pos < to) out += f.text.slice(pos, to);
    return out;
  };

  // parts: [[from, to], ...] character ranges, joined with an ellipsis.
  const snippet = (parts) => {
    const len = f.text.length;
    const norm = parts
      .map(([a, b]) => [Math.max(0, a), Math.min(len, b)])
      .filter(([a, b]) => b > a)
      .sort((x, y) => x[0] - y[0]);
    const merged = [];
    for (const p of norm) {
      const last = merged[merged.length - 1];
      if (last && p[0] <= last[1] + 8) last[1] = Math.max(last[1], p[1]);
      else merged.push([...p]);
    }
    if (!merged.length) return null;
    let s = merged.map(([a, b]) => slice(a, b).replace(/\s+/g, ' ').trim()).join(' … ');
    if (s.length > 220) s = `${s.slice(0, 217)}...`;
    return (merged[0][0] > 0 ? '…' : '') + s + (merged[merged.length - 1][1] < len ? '…' : '');
  };

  return { ...f, lineAt, snippet, redact };
}

const maskSecret = (s) => `${s.slice(0, 4)}…[redacted, ${s.length} chars]`;

const DOC_FILE = /\.(md|mdx|rst|adoc|txt|d\.ts)$|(^|\/)(LICEN[CS]E|COPYING|NOTICE|AUTHORS)[^/]*$/i;
const HASH_COMMENT_FILE = /\.(py|rb|sh|bash|zsh|ya?ml|toml|ini|cfg|conf|env|properties|pl|r)$|(^|\/)\.env[\w.]*$|(^|\/)Dockerfile$/i;

// True when the position sits in documentation or in a comment line: places where example
// keys are routinely printed. Used to soften "secret left in code" findings only, never the
// behaviour checks.
function docContext(file, offset) {
  if (DOC_FILE.test(file.path)) return true;
  const lineStart = file.text.lastIndexOf('\n', offset - 1) + 1;
  const prefix = file.text.slice(lineStart, Math.min(offset, lineStart + 200)).trimStart();
  if (/^(\*|\/\/|\/\*|<!--)/.test(prefix)) return true;
  return HASH_COMMENT_FILE.test(file.path) && prefix.startsWith('#');
}

const TEST_PATH = /(^|\/)(tests?|__tests__|__mocks__|spec|e2e|fixtures?|mocks?|examples?|samples?|demo|docs?)(\/|$)|\.(test|spec|stories)\.[cm]?[jt]sx?$|(_test\.(go|py)|(^|\/)test_[^/]*\.py)$/i;

module.exports = { SEVERITIES, rank, downgrade, makeFile, maskSecret, TEST_PATH, docContext, DOC_FILE };
