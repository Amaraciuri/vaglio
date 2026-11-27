'use strict';
// A public table of post-quantum readiness: the same outside-in TLS check as `vaglio domain`, run on a list of sites.
const fs = require('node:fs');
const path = require('node:path');
const { checkDomain, localSupport } = require('./tls');
const pkg = require('../package.json');

const DEFAULT_LIST = path.join(__dirname, '..', 'boards', 'finance.txt');

function parseList(text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim();
    if (!line) continue;
    const parts = line.split('|').map((s) => s.trim());
    const [category, name, domain] = parts.length >= 3 ? parts : parts.length === 2 ? ['Sites', parts[0], parts[1]] : ['Sites', parts[0], parts[0]];
    if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/i.test(domain)) continue;
    out.push({ category, name, domain: domain.toLowerCase() });
  }
  return out;
}

async function measure(entry, opts) {
  const check = opts.check || checkDomain;
  const hosts = [entry.domain, ...(entry.domain.startsWith('www.') ? [] : [`www.${entry.domain}`])];
  let r = null;
  let host = entry.domain;
  for (const h of hosts) {
    host = h;
    try {
      r = await check(h, { timeoutMs: opts.timeoutMs || 8000, testLegacy: true, lookup: opts.lookup });
    } catch (e) {
      r = { reachable: false, error: e.code || e.message };
    }
    if (r.reachable) break;
  }
  if (!r.reachable) return { ...entry, host, reachable: false, error: r.error || 'unreachable' };
  const c = r.certificate || {};
  return {
    ...entry,
    host,
    reachable: true,
    trusted: r.trusted,
    pq: r.postQuantum.tested ? r.postQuantum.hybridKeyExchange : null,
    groups: r.postQuantum.groups,
    dropped: r.postQuantum.connectionDropped || false,
    tls13: r.protocols.tls13,
    tls12: r.protocols.tls12,
    legacy: r.protocols.legacy || false,
    cert: { keyType: c.keyType || null, keySize: c.keySize || null, curve: c.curve || null, issuer: c.issuer || null, validTo: c.validTo || null },
  };
}

async function runBoard(entries, opts = {}) {
  const started = Date.now();
  const results = new Array(entries.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(opts.concurrency || 6, entries.length) }, async () => {
    while (next < entries.length) {
      const i = next++;
      results[i] = await measure(entries[i], opts);
      if (opts.onResult) opts.onResult(results[i], i, entries.length);
    }
  });
  await Promise.all(workers);
  return {
    tool: 'vaglio',
    version: pkg.version,
    kind: 'board',
    schema: 1,
    title: opts.title || 'Post-quantum readiness in finance and crypto',
    measuredAt: new Date(started).toISOString(),
    ms: Date.now() - started,
    measuredWith: `Node.js ${process.versions.node}, OpenSSL ${process.versions.openssl}`,
    pqTestable: localSupport('X25519MLKEM768'),
    entries: results,
  };
}

function summarize(board) {
  const live = board.entries.filter((e) => e.reachable);
  const byCat = new Map();
  for (const e of board.entries) {
    const c = byCat.get(e.category) || { category: e.category, total: 0, reachable: 0, pq: 0 };
    c.total++;
    if (e.reachable) c.reachable++;
    if (e.pq) c.pq++;
    byCat.set(e.category, c);
  }
  return {
    total: board.entries.length,
    reachable: live.length,
    pq: live.filter((e) => e.pq).length,
    tls13: live.filter((e) => e.tls13).length,
    legacy: live.filter((e) => e.legacy).length,
    categories: [...byCat.values()],
  };
}

function readBoard(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

module.exports = { parseList, runBoard, summarize, readBoard, measure, DEFAULT_LIST };
