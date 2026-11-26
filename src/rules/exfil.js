'use strict';
// The check at the heart of the tool: does a wallet secret (seed phrase, private key)
// get sent over the network, written to storage in clear, or printed to logs?
//
// This is pattern matching on distance, not data-flow analysis. It finds places a person
// must look at. It does not prove a leak, and well-hidden code can escape it.

const SENSITIVE_SRC =
  'mnemonic|seed[_\\s-]?phrase|recovery[_\\s-]?phrase|secret[_\\s-]?(?:recovery[_\\s-]?)?phrase|' +
  'private[_\\s-]?key|(?<![A-Za-z0-9_])(?:p_key|pkey|priv_?key)(?![A-Za-z0-9_])|' +
  'pass[_-]?phrase|xprv|seed[_-]?words?|wallet[_-]?seed';
const SENSITIVE = new RegExp(SENSITIVE_SRC, 'gi');
const SENSITIVE_ONCE = new RegExp(SENSITIVE_SRC, 'i');

const SINK = new RegExp(
  [
    '\\b(?:fetch|sendBeacon)\\s*\\(',
    '\\baxios\\b(?:\\s*\\.\\s*(?:post|put|patch|get|request))?\\s*\\(',
    '\\bnew\\s+(?:XMLHttpRequest|WebSocket)\\b',
    '\\$\\.(?:ajax|post)\\s*\\(',
    '\\bhttps?\\.request\\s*\\(',
    '\\brequests\\.(?:post|put)\\s*\\(',
    '\\b(?:OkHttpClient|Retrofit|HttpURLConnection|URLSession|Alamofire)\\b',
    '\\b(?:dio|http|client|api)\\.(?:post|put)\\s*\\(',
  ].join('|'),
  'g',
);

const PAYLOAD_HINT = /\b(?:body|data|params|payload|json|form(?:Data)?|JSON\.stringify|send)\b/i;

const STORAGE = new RegExp(
  [
    '\\b(?:localStorage|sessionStorage)\\.setItem\\s*\\(',
    '\\b(?:chrome|browser)\\.storage\\.(?:local|sync)\\.set\\s*\\(',
    '\\bAsyncStorage\\.setItem\\s*\\(',
    '\\.putString\\s*\\(',
    '\\bUserDefaults\\b[^\\n]{0,40}\\.set\\s*\\(',
  ].join('|'),
  'g',
);
const LOGS = /\bconsole\.(?:log|info|debug|warn|error)\s*\(|\bLog\.[dievw]\s*\(|\bNSLog\s*\(|\bprint(?:ln)?\s*\(|\blogger\.(?:info|debug|warn|error)\s*\(/g;

// Field names that, found as a bare string inside a compiled app, hint at a secret in an API payload.
const BINARY_FIELD = /^(?:p_key|pkey|mnemonic|seed_phrase|seedPhrase|private_key|privateKey|recovery_phrase|recoveryPhrase|secret_phrase|passphrase)$/;

// Files that describe code but do not run: no behaviour to check.
const NOT_CODE = /\.(md|mdx|rst|adoc|txt|d\.ts|csv|lock)$/i;
// Removes the text of string literals, keeping what is interpolated into template strings.
const stripStrings = (s) =>
  s
    .replace(/`(?:[^`\\]|\\.)*`/g, (t) => (t.match(/\$\{[^}]*\}/g) || []).join(' '))
    .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""');

// Text of a call from its opening parenthesis to the matching closing one (string-aware, bounded).
function callText(text, open, max) {
  let depth = 0;
  let quote = null;
  const end = Math.min(text.length, open + max);
  for (let i = open; i < end; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return text.slice(open, i + 1);
  }
  return text.slice(open, end);
}

const NEAR = 260;
const SAME_BLOCK = 1500;
const MAX_PER_FILE = 8;

function offsets(re, text, cap) {
  const out = [];
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) && out.length < cap) out.push({ at: m.index, len: m[0].length, text: m[0] });
  return out;
}

// Nearest sink at or before `at` (index into sorted sinks), or -1.
function lastBefore(sinks, at) {
  let lo = 0;
  let hi = sinks.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (sinks[mid].at <= at) {
      ans = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return ans;
}

function exfil(file, add) {
  if (file.binary) {
    const names = new Set();
    for (const line of file.text.split('\n')) if (BINARY_FIELD.test(line)) names.add(line);
    if (names.size) {
      add({
        id: 'secret-field-in-binary',
        category: 'key-exfiltration',
        severity: 'medium',
        title: `Compiled code contains secret-named fields: ${[...names].slice(0, 5).join(', ')}`,
        offset: file.text.indexOf([...names][0]),
        length: 0,
        noSnippet: true,
        detail: 'Field names like these inside an app often mean the value is put into a request or saved. Compiled code cannot be followed line by line here.',
        fix: 'Check what the app sends to its servers (list below) with a network inspector, or review the source.',
      });
    }
    return;
  }

  if (NOT_CODE.test(file.path)) return;
  const sens = offsets(SENSITIVE, file.text, 5000);
  if (!sens.length) return;
  const sinks = offsets(SINK, file.text, 5000);

  // Best finding per network call.
  const bySink = new Map();
  let farCount = 0;
  let farFirst = null;
  for (const s of sens) {
    const bi = lastBefore(sinks, s.at);
    const before = bi >= 0 ? sinks[bi] : null;
    const after = bi + 1 < sinks.length ? sinks[bi + 1] : null;
    const tail = file.text.slice(s.at + s.len, s.at + s.len + 6);
    const head = file.text.slice(Math.max(0, s.at - 1), s.at);
    const keyLike = /^["'`]?\s*:/.test(tail) || /["'`]/.test(head);

    let level = null;
    let sink = null;
    if (before && s.at - before.at <= NEAR) {
      const between = file.text.slice(before.at, s.at);
      level = keyLike || PAYLOAD_HINT.test(between) ? 'high' : 'medium';
      sink = before;
    } else if (after && after.at - s.at <= NEAR) {
      level = keyLike ? 'medium' : 'low';
      sink = after;
    } else {
      const d = Math.min(before ? s.at - before.at : Infinity, after ? after.at - s.at : Infinity);
      if (d <= SAME_BLOCK) {
        farCount++;
        farFirst = farFirst || s;
      }
      continue;
    }
    const prev = bySink.get(sink.at);
    const order = { high: 0, medium: 1, low: 2 };
    if (!prev || order[level] < order[prev.level]) bySink.set(sink.at, { level, sink, s });
  }

  const hits = [...bySink.values()].sort((a, b) => a.sink.at - b.sink.at);
  let shown = 0;
  let extra = 0;
  for (const h of hits) {
    if (h.level === 'low') {
      farCount++;
      farFirst = farFirst || h.s;
      continue;
    }
    if (shown >= MAX_PER_FILE) {
      extra++;
      continue;
    }
    shown++;
    const from = Math.min(h.sink.at, h.s.at);
    const to = Math.max(h.sink.at + h.sink.len, h.s.at + h.s.len);
    // Short span: show it whole. Long span: show the call and the secret, skipping the middle.
    const parts =
      to - from <= 140
        ? [[from - 10, to + 30]]
        : [
            [h.sink.at - 6, h.sink.at + 70],
            [h.s.at - 45, h.s.at + h.s.len + 30],
          ];
    add({
      id: h.level === 'high' ? 'secret-in-network-call' : 'secret-near-network-call',
      category: 'key-exfiltration',
      severity: h.level,
      title:
        h.level === 'high'
          ? `"${h.s.text}" appears inside a network request`
          : `"${h.s.text}" is handled right next to a network request`,
      offset: from,
      length: to - from,
      parts,
      detail:
        h.level === 'high'
          ? 'A value named like a wallet secret sits in the data of an outgoing request. A seed phrase or private key must never leave the device.'
          : 'A value named like a wallet secret is used close to an outgoing request. It may or may not be part of what is sent.',
      fix: 'Read this code. If the secret is sent, remove it from the request: sign on the device and send only the signature or the public address.',
    });
  }
  if (extra) {
    add({
      id: 'secret-near-network-call',
      category: 'key-exfiltration',
      severity: 'medium',
      title: `${extra} more places where wallet secrets meet network requests in this file`,
      offset: 0,
      length: 0,
      noSnippet: true,
      detail: 'Too many to list one by one.',
      fix: 'Review the whole file.',
    });
  }
  if (farCount && !shown) {
    add({
      id: 'secret-and-network-same-block',
      category: 'key-exfiltration',
      severity: 'low',
      title: `Wallet secrets and network requests in the same area of code (${farCount}×)`,
      offset: farFirst.at,
      length: farFirst.len,
      detail: 'No direct link found, but the two live close together.',
      fix: 'Worth a quick look to confirm the secret stays local.',
    });
  }

  for (const [re, kind] of [
    [STORAGE, 'storage'],
    [LOGS, 'log'],
  ]) {
    re.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = re.exec(file.text)) && n < MAX_PER_FILE) {
      const win = callText(file.text, m.index + m[0].length - 1, 240);
      // A log line that only mentions the word in its message text is not a leak: look at what is passed in.
      const hit = SENSITIVE_ONCE.exec(kind === 'log' ? stripStrings(win) : win);
      if (!hit) continue;
      n++;
      const sync = /storage\.sync/.test(m[0]);
      add({
        id: kind === 'storage' ? 'secret-in-storage' : 'secret-in-logs',
        category: 'key-exfiltration',
        severity: sync ? 'high' : 'medium',
        title:
          kind === 'storage'
            ? `"${hit[0]}" written to ${sync ? 'synced browser storage' : 'local storage'}`
            : `"${hit[0]}" written to logs`,
        offset: m.index,
        length: Math.min(m[0].length + win.length, 130),
        before: 0,
        after: 0,
        detail:
          kind === 'storage'
            ? sync
              ? 'Synced storage is copied to the browser account and to every device signed in to it.'
              : 'Unless it is encrypted first with a password only the user knows, any code with access to this storage can read it.'
            : 'Logs get copied into crash reports, support tickets and monitoring tools.',
        fix:
          kind === 'storage'
            ? 'Store only an encrypted vault, with the key derived from the user password. Never use synced storage for secrets.'
            : 'Remove the log line.',
      });
    }
  }
}

module.exports = { exfil, SENSITIVE_SRC };
