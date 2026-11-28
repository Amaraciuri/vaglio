'use strict';
// Public lists of phishing, scam and malware domains, downloaded once a day and kept on disk.
// Only domain names are compared: nothing about the scanned site is sent to the list publishers.
//
// Optional, with a free key: URLhaus (abuse.ch) and Google Safe Browsing. Those two receive the
// host names that are checked, so they are used only when their key is configured.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { getText, getJson } = require('./net');
const pkg = require('../../package.json');

const hostOf = (u) => {
  try {
    return new URL(u.trim()).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }
};
const clean = (d) => String(d || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');

const SOURCES = [
  {
    id: 'metamask',
    name: 'MetaMask phishing list',
    url: 'https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json',
    parse: (t) => {
      const j = JSON.parse(t);
      return { deny: j.blacklist || j.blocklist || [], allow: j.whitelist || j.allowlist || [], fuzzy: j.fuzzylist || [] };
    },
  },
  { id: 'scamsniffer', name: 'ScamSniffer', url: 'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json', parse: (t) => ({ deny: JSON.parse(t) }) },
  {
    id: 'polkadot',
    name: 'Polkadot{.js} phishing list',
    url: 'https://raw.githubusercontent.com/polkadot-js/phishing/master/all.json',
    parse: (t) => {
      const j = JSON.parse(t);
      return { deny: j.deny || [], allow: j.allow || [] };
    },
  },
  { id: 'openphish', name: 'OpenPhish', url: 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt', parse: (t) => ({ deny: t.split('\n').map(hostOf).filter(Boolean) }), urls: true },
];

// One host serves many unrelated people by path (a shared document, a short link): a phishing page
// there says nothing about the host itself.
const SHARED_BY_PATH = [
  'google.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'goo.gl', 'forms.gle', 'g.page', 'youtube.com', 'youtu.be',
  'microsoft.com', 'live.com', 'office.com', 'office365.com', 'sharepoint.com', '1drv.ms', 'windows.net', 'azureedge.net', 'outlook.com',
  'apple.com', 'icloud.com', 'amazonaws.com', 'cloudfront.net', 'dropbox.com', 'dropboxusercontent.com', 'box.com', 'wetransfer.com', 'mega.nz',
  'github.com', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org', 'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com', 'cloudflare.com',
  'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'gateway.pinata.cloud', 'w3s.link', 'nftstorage.link',
  'telegra.ph', 't.me', 'telegram.me', 'discord.com', 'discord.gg', 'x.com', 'twitter.com', 't.co', 'facebook.com', 'fb.com', 'instagram.com',
  'linkedin.com', 'lnkd.in', 'medium.com', 'notion.so', 'airtable.com', 'typeform.com', 'jotform.com', 'linktr.ee', 'bit.ly', 'tinyurl.com',
  'rebrand.ly', 'cutt.ly', 'is.gd', 'ow.ly', 'buff.ly', 'shorturl.at', 'wa.me', 'whatsapp.com', 'canva.com', 'figma.com', 'docusign.net',
  'mailchimp.com', 'list-manage.com', 'sendgrid.net', 'hubspot.com', 'salesforce.com', 'zoom.us', 'paypal.com', 'stripe.com', 'wikipedia.org',
];
// Every subdomain of these belongs to a different customer: never treat the parent as listed.
const PLATFORM_ROOTS = new Set([
  'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'github.io', 'gitlab.io', 'web.app', 'firebaseapp.com', 'herokuapp.com', 'onrender.com',
  'fly.dev', 'railway.app', 'up.railway.app', 'glitch.me', 'repl.co', 'replit.app', 'surge.sh', 'gitbook.io', 'webflow.io', 'framer.app', 'framer.website',
  'wixsite.com', 'godaddysites.com', 'weebly.com', 'square.site', 'carrd.co', 'blogspot.com', 'wordpress.com', 'notion.site', 'super.site',
  'myshopify.com', 'azurewebsites.net', 'appspot.com', 'web.core.windows.net', 'r2.dev', 'b-cdn.net', 'ngrok.io', 'ngrok-free.app',
  'duckdns.org', 'ddns.net', 'hopto.org', 'no-ip.org', 'eth.limo', 'eth.link', 'fleek.co', 'on-fleek.app', 'ipns.dweb.link', 'amplifyapp.com',
  'lovable.app', 'bolt.new', 'netlify.com', 'vercel.com', 'cloudfront.net', 'translate.goog', 'webcindario.com', '000webhostapp.com', 'weeblysite.com',
]);

function isShared(host) {
  return SHARED_BY_PATH.some((d) => host === d || host.endsWith(`.${d}`));
}

/**
 * Builds a lookup from list contents. lists: [{ name, deny: [...], allow: [...], fuzzy: [...] }]
 */
function fromLists(lists, meta = {}) {
  const deny = new Map();
  const allow = new Set();
  const fuzzy = new Set();
  const names = [];
  lists.forEach((l, i) => {
    names[i] = l.name;
    const bit = 1 << i;
    for (const d of l.deny || []) {
      const k = clean(d);
      if (!k || !k.includes('.') || PLATFORM_ROOTS.has(k)) continue;
      deny.set(k, (deny.get(k) || 0) | bit);
    }
    for (const d of l.allow || []) allow.add(clean(d));
    for (const d of l.fuzzy || []) fuzzy.add(clean(d));
  });
  return {
    size: deny.size,
    names,
    fuzzy: [...fuzzy],
    loadedAt: meta.loadedAt || new Date().toISOString(),
    status: meta.status || lists.map((l) => ({ id: l.id || l.name, name: l.name, entries: (l.deny || []).length })),
    // Returns { matched, lists: [names] } or null.
    lookup(hostname) {
      const host = clean(hostname);
      if (!host || isShared(host)) return null;
      const labels = host.split('.');
      for (let i = 0; i <= labels.length - 2; i++) {
        const cand = labels.slice(i).join('.');
        if (PLATFORM_ROOTS.has(cand)) break;
        if (allow.has(cand)) return null;
        const bits = deny.get(cand);
        if (bits) return { matched: cand, lists: names.filter((_, n) => bits & (1 << n)) };
      }
      return null;
    },
  };
}

function defaultCacheDir() {
  const base = process.env.XDG_CACHE_HOME || (process.platform === 'darwin' ? path.join(os.homedir(), 'Library', 'Caches') : path.join(os.homedir(), '.cache'));
  return path.join(base, 'vaglio');
}

/**
 * Loads the public lists, from the cache when it is fresh enough. Never throws: a list that cannot be
 * fetched and has no cached copy is reported in status and left out.
 */
async function loadIntel(opts = {}) {
  const dir = opts.cacheDir || defaultCacheDir();
  const maxAge = (opts.maxAgeHours ?? 24) * 3600000;
  const fetchText = opts.fetchText || ((u) => getText(u, { timeoutMs: 45000, maxBytes: 40 * 1024 * 1024 }));
  const sources = opts.sources || SOURCES;
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
    /* cache not writable: lists are still used for this run */
  }
  const lists = [];
  const status = [];
  await Promise.all(sources.map(async (src, i) => {
    const file = path.join(dir, `${src.id}.txt`);
    let text = null;
    let fetchedAt = null;
    let error = null;
    let stale = false;
    try {
      const st = fs.statSync(file);
      if (!opts.force && Date.now() - st.mtimeMs < maxAge) {
        text = fs.readFileSync(file, 'utf8');
        fetchedAt = st.mtime.toISOString();
      }
    } catch {
      /* not cached yet */
    }
    if (text === null) {
      try {
        text = await fetchText(src.url);
        fetchedAt = new Date().toISOString();
        try {
          fs.writeFileSync(file, text);
        } catch {
          /* cache not writable */
        }
      } catch (e) {
        error = e.code || e.message;
        try {
          text = fs.readFileSync(file, 'utf8');
          fetchedAt = fs.statSync(file).mtime.toISOString();
          stale = true;
        } catch {
          /* nothing to fall back to */
        }
      }
    }
    let parsed = null;
    if (text !== null) {
      try {
        parsed = src.parse(text);
      } catch (e) {
        error = `could not read the list (${e.message})`;
      }
    }
    lists[i] = parsed ? { id: src.id, name: src.name, ...parsed } : { id: src.id, name: src.name, deny: [] };
    status[i] = { id: src.id, name: src.name, entries: parsed ? (parsed.deny || []).length : 0, fetchedAt, stale, error: parsed ? (stale ? error : null) : error || 'not available' };
  }));
  const intel = fromLists(lists, { status });
  intel.remote = remoteChecks(opts.env || process.env, opts.fetchJson);
  return intel;
}

// ---------- optional keyed services ----------
function remoteChecks(env, fetchJson = getJson) {
  const checks = [];
  if (env.VAGLIO_ABUSECH_KEY) {
    checks.push({
      name: 'URLhaus',
      async run(hosts) {
        const out = [];
        for (const host of hosts.slice(0, 15)) {
          try {
            const r = await fetchJson('https://urlhaus-api.abuse.ch/v1/host/', { body: `host=${encodeURIComponent(host)}`, form: true, headers: { 'auth-key': env.VAGLIO_ABUSECH_KEY }, timeoutMs: 10000 });
            if (r && r.query_status === 'ok' && Array.isArray(r.urls) && r.urls.length) {
              const online = r.urls.filter((u) => u.url_status === 'online').length;
              out.push({ host, list: 'URLhaus', online, total: Number(r.url_count) || r.urls.length });
            }
          } catch {
            /* skipped */
          }
        }
        return out;
      },
    });
  }
  if (env.VAGLIO_SAFE_BROWSING_KEY) {
    checks.push({
      name: 'Google Safe Browsing',
      async run(hosts) {
        try {
          const r = await fetchJson(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(env.VAGLIO_SAFE_BROWSING_KEY)}`, {
            body: {
              client: { clientId: 'vaglio', clientVersion: pkg.version },
              threatInfo: {
                threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                platformTypes: ['ANY_PLATFORM'],
                threatEntryTypes: ['URL'],
                threatEntries: hosts.slice(0, 50).flatMap((h) => [{ url: `https://${h}/` }, { url: `http://${h}/` }]),
              },
            },
            timeoutMs: 10000,
          });
          const seen = new Map();
          for (const m of (r && r.matches) || []) {
            const h = hostOf(m.threat && m.threat.url);
            if (h && !seen.has(h)) seen.set(h, { host: h, list: 'Google Safe Browsing', online: 1, threat: String(m.threatType || '').toLowerCase().replace(/_/g, ' ') });
          }
          return [...seen.values()];
        } catch {
          return [];
        }
      },
    });
  }
  return checks;
}

module.exports = { loadIntel, fromLists, SOURCES, PLATFORM_ROOTS, isShared, defaultCacheDir, hostOf };
