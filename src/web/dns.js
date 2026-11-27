'use strict';
// DNS over HTTPS. Used instead of the system resolver because it also says whether the answer was
// validated with DNSSEC (the AD flag), and because it works the same on every host.
const { getJson } = require('./net');

const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
const ENDPOINTS = [
  (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}&do=1`,
  (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`,
];

// Returns { status, ad, answers: [{ name, type, data }] }. status 0 = NOERROR, 3 = NXDOMAIN.
function makeResolver(opts = {}) {
  const cache = new Map();
  const fetchJson = opts.fetchJson || ((url) => getJson(url, { headers: { accept: 'application/dns-json' }, timeoutMs: 8000 }));
  return async function resolve(name, type) {
    const key = `${name.toLowerCase()}|${type}`;
    if (cache.has(key)) return cache.get(key);
    const p = (async () => {
      let lastErr;
      for (const ep of ENDPOINTS) {
        try {
          const j = await fetchJson(ep(name, type));
          return {
            status: j.Status,
            ad: !!j.AD,
            answers: (j.Answer || []).map((a) => ({ name: a.name, type: a.type, data: String(a.data) })),
          };
        } catch (e) {
          lastErr = e;
        }
      }
      throw lastErr || new Error('DNS lookup failed');
    })();
    cache.set(key, p);
    return p;
  };
}

// TXT answers arrive as quoted chunks: "v=spf1 include:a" "include:b" → v=spf1 include:a include:b
function txtValue(data) {
  const parts = data.match(/"((?:[^"\\]|\\.)*)"/g);
  return parts ? parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, '$1')).join('') : data;
}

module.exports = { makeResolver, txtValue, TYPES };
