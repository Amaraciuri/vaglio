'use strict';
// Passive website scan: reads what any visitor's browser receives, never submits or attacks anything.
const net = require('node:net');
const { request, fetchFollow, makeAgents, makeLookup, checkUrl, getJson, BlockedError } = require('./net');
const { makeResolver, txtValue } = require('./dns');
const { readPage } = require('./html');
const C = require('./checks');
const { headerFixes, dnsFixes, caDomain } = require('./fixes');
const { checkDomain } = require('../tls');
const { inspectFile } = require('../scan');
const { secrets } = require('../rules/secrets');
const { rank } = require('../util');
const { probeFiles, findSupabase, probeSupabase, probeFirebase, probeUploads } = require('./deep');
const { malware } = require('../rules/malware');
const T = require('./threats');
const { loadIntel } = require('./intel');
const { getRaw } = require('./net');
const pkg = require('../../package.json');

class ScanError extends Error {}

const LIB_LABELS = {
  jquery: 'jQuery', 'jquery-ui': 'jQuery UI', 'jquery-migrate': 'jQuery Migrate', bootstrap: 'Bootstrap', lodash: 'Lodash', underscore: 'Underscore',
  moment: 'Moment.js', angular: 'AngularJS', vue: 'Vue', handlebars: 'Handlebars', axios: 'Axios', dompurify: 'DOMPurify',
};
const libLabel = (name) => LIB_LABELS[name] || name;

const STEPS = [
  ['connect', 'Reaching the site'],
  ['https', 'HTTPS and redirects'],
  ['pages', 'Reading pages'],
  ['code', 'Checking the code the pages load'],
  ['tls', 'Encryption and post-quantum'],
  ['dns', 'Domain and email records'],
  ['subdomains', 'Subdomains'],
  ['libraries', 'Known vulnerabilities in libraries'],
  ['threats', 'Malware, phishing and wallet safety'],
  ['owner', 'Owner checks: private files and open databases'],
  ['report', 'Writing the report'],
];

const NON_HTML = /\.(pdf|jpe?g|png|gif|webp|avif|svg|ico|bmp|zip|gz|tgz|rar|7z|mp4|mp3|m4a|wav|ogg|webm|mov|woff2?|ttf|otf|eot|css|js|mjs|json|xml|rss|atom|txt|csv|docx?|xlsx?|pptx?|apk|dmg|exe)$/i;
const WEIGHTS = { critical: 35, high: 15, medium: 6, low: 2, info: 0 };
const LOW_CAP = 10;

const SECTIONS = {
  https: 'Connection', redirect: 'Connection', cert: 'Connection', 'cert-expiry': 'Connection', tls13: 'Connection', 'legacy-tls': 'Connection', pq: 'Connection',
  hsts: 'Headers', csp: 'Headers', framing: 'Headers', nosniff: 'Headers', referrer: 'Headers', permissions: 'Headers', banner: 'Headers',
  cookies: 'Cookies', 'cookies-httponly': 'Cookies',
  mixed: 'Page content', forms: 'Page content', sri: 'Page content',
  'service-keys': 'Code', secrets: 'Code', libraries: 'Code',
  spf: 'Domain and email', dmarc: 'Domain and email', dnssec: 'Domain and email', caa: 'Domain and email', subdomains: 'Domain and email',
  'exposed-files': 'Owner checks', 'open-database': 'Owner checks', uploads: 'Owner checks',
  blocklists: 'Malware and phishing', lookalike: 'Malware and phishing', injected: 'Malware and phishing', redirects: 'Malware and phishing', drainer: 'Wallet safety', wallet: 'Wallet safety', registrar: 'Domain and email',
};
const SENSITIVE_TABLE = /user|profile|account|customer|client|order|payment|invoice|message|chat|lead|contact|email|subscriber|wallet|transaction|admin|session|token|secret|key|booking|patient|address|phone|document|file|application|member|employee|salary|card/i;

const THIRD_PARTY_NAMES = [
  [/googletagmanager\.com$/, 'Google Tag Manager'], [/google-analytics\.com$/, 'Google Analytics'], [/doubleclick\.net$/, 'Google Ads'],
  [/googlesyndication\.com$/, 'Google AdSense'], [/fonts\.(googleapis|gstatic)\.com$/, 'Google Fonts'], [/(^|\.)google\.com$/, 'Google'],
  [/connect\.facebook\.net$/, 'Meta Pixel'], [/hotjar\.com$/, 'Hotjar'], [/clarity\.ms$/, 'Microsoft Clarity'], [/static\.cloudflareinsights\.com$/, 'Cloudflare Analytics'],
  [/js\.stripe\.com$/, 'Stripe'], [/(youtube|youtube-nocookie)\.com$/, 'YouTube'], [/vimeo\.com$/, 'Vimeo'], [/intercom(cdn)?\.(io|com)$/, 'Intercom'],
  [/hs-scripts\.com$|hubspot\.com$/, 'HubSpot'], [/tawk\.to$/, 'Tawk.to'], [/crisp\.chat$/, 'Crisp'], [/cdn\.jsdelivr\.net$/, 'jsDelivr CDN'],
  [/unpkg\.com$/, 'unpkg CDN'], [/cdnjs\.cloudflare\.com$/, 'cdnjs CDN'], [/code\.jquery\.com$/, 'jQuery CDN'], [/gravatar\.com$/, 'Gravatar'],
  [/wp\.com$/, 'WordPress.com'], [/recaptcha\.net$|gstatic\.com$/, 'Google (reCAPTCHA, static files)'], [/tiktok\.com$/, 'TikTok Pixel'],
  [/linkedin\.com$|licdn\.com$/, 'LinkedIn'], [/twitter\.com$|x\.com$|twimg\.com$/, 'X / Twitter'], [/calendly\.com$/, 'Calendly'],
];

function normalizeTarget(input, policy = {}) {
  let s = String(input || '').trim();
  if (!s) throw new ScanError('Enter a website address.');
  if (s.length > 2000) throw new ScanError('That address is too long.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`;
  let url;
  try {
    url = checkUrl(s, policy);
  } catch (e) {
    throw new ScanError(e instanceof BlockedError ? `This address cannot be scanned: ${e.message}.` : 'That does not look like a website address.');
  }
  url.hash = '';
  const host = url.hostname.toLowerCase();
  const isIp = net.isIP(host.replace(/^\[|\]$/g, '')) > 0;
  if (!isIp && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host) && !(policy.allowPrivate && host === 'localhost')) {
    throw new ScanError('That does not look like a website address.');
  }
  return { url, host, isIp, apex: host.replace(/^www\./, '') };
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(size, items.length) }, async () => {
    while (i < items.length) {
      const n = i++;
      out[n] = await fn(items[n], n);
    }
  });
  await Promise.all(workers);
  return out;
}

// ---------- robots.txt and sitemaps ----------
function parseRobots(text) {
  const groups = [];
  const sitemaps = [];
  let cur = null;
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim();
    if (!line) continue;
    const i = line.indexOf(':');
    if (i < 0) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const val = line.slice(i + 1).trim();
    if (key === 'sitemap') sitemaps.push(val);
    else if (key === 'user-agent') {
      if (!cur || cur.rules.length) {
        cur = { agents: [], rules: [] };
        groups.push(cur);
      }
      cur.agents.push(val.toLowerCase());
    } else if ((key === 'disallow' || key === 'allow') && cur) cur.rules.push({ allow: key === 'allow', path: val });
  }
  const group = groups.find((g) => g.agents.some((a) => a.includes('vaglio'))) || groups.find((g) => g.agents.includes('*'));
  const rules = (group ? group.rules : [])
    .filter((r) => r.path)
    .map((r) => ({
      ...r,
      re: new RegExp(`^${r.path.replace(/[.+?^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\\\$$|\$$/, '$')}`),
    }));
  return {
    sitemaps,
    allowed(pathname) {
      let best = null;
      for (const r of rules) {
        if (!r.re.test(pathname)) continue;
        if (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow)) best = r;
      }
      return !best || best.allow;
    },
  };
}

const locs = (xml) => [...String(xml).matchAll(/<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)\s*(?:\]\]>)?\s*<\/loc>/gi)].map((m) => m[1].replace(/&amp;/g, '&'));

// ---------- the scan ----------
async function scanSite(input, opts = {}) {
  const policy = opts.policy || {};
  const maxPages = Math.max(1, Math.min(opts.maxPages ?? 20, 200));
  const onProgress = opts.onProgress || (() => {});
  const resolver = opts.resolver || makeResolver({ fetchJson: opts.fetchJson ? (u) => opts.fetchJson(u, {}) : undefined });
  const fetchJson = opts.fetchJson || getJson;
  const deadline = Date.now() + (opts.budgetMs ?? 100000);
  const started = Date.now();
  const agents = makeAgents();
  const agentFor = (u) => (u.startsWith('https:') ? agents.https : agents.http);
  const req = (u, o = {}) => request(u, { policy, agent: agentFor(u), ...o });
  const follow = (u, o = {}) => fetchFollow(u, { policy, agent: agentFor(u), ...o });

  const target = normalizeTarget(input, policy);
  const step = (id, state, note) => onProgress({ step: id, state, note: note || null });
  const evaluated = new Set();
  const found = new Map();
  const limits = [];

  const addIssue = (id, data = {}) => {
    const def = C.ISSUES[id];
    if (!def) throw new Error(`unknown issue ${id}`);
    let f = found.get(id);
    if (!f) {
      f = { id, ...def, severity: data.severity || def.severity, affected: new Set(), evidence: [] };
      found.set(id, f);
    }
    if (data.severity && rank(data.severity) < rank(f.severity)) f.severity = data.severity;
    if (data.where) f.affected.add(data.where);
    if (data.evidence && f.evidence.length < 8 && !f.evidence.some((e) => JSON.stringify(e) === JSON.stringify(data.evidence))) f.evidence.push(data.evidence);
    if (data.detail) f.detail = data.detail;
    if (data.fix) f.fix = data.fix;
    if (data.title) f.title = data.title;
    return f;
  };

  // 1. connect
  step('connect', 'start');
  let first;
  let httpsFailed = null;
  try {
    first = await follow(target.url.href);
  } catch (e) {
    if (e.code === 'EBLOCKED') throw new ScanError(`This address cannot be scanned: ${e.message}.`);
    if (target.url.protocol === 'https:') {
      httpsFailed = e.code || e.message;
      const alt = new URL(target.url.href);
      alt.protocol = 'http:';
      try {
        first = await follow(alt.href);
      } catch (e2) {
        if (e2.code === 'EBLOCKED') throw new ScanError(`This address cannot be scanned: ${e2.message}.`);
        throw new ScanError(`Could not reach ${target.host} (${e.code || e.message}).`);
      }
    } else throw new ScanError(`Could not reach ${target.host} (${e.code || e.message}).`);
  }
  const finalUrl = new URL(first.url);
  const siteHost = finalUrl.host;
  const siteHostname = finalUrl.hostname.toLowerCase();
  const apex = target.isIp ? null : siteHostname.replace(/^www\./, '');
  const isHttps = finalUrl.protocol === 'https:';
  const sameSite = (h) => h === siteHostname || (apex && (h === apex || h.endsWith(`.${apex}`)));
  const hostFromUrl = (u) => {
    try {
      return new URL(u).hostname.toLowerCase();
    } catch {
      return null;
    }
  };
  let report_rdap = null;
  step('connect', 'done', `${first.chain.length > 1 ? `redirected to ${finalUrl.href}` : finalUrl.href}`);

  // 2. https
  step('https', 'start');
  evaluated.add('https');
  const httpsInfo = { finalUrl: finalUrl.href, httpsAvailable: isHttps, httpRedirect: null, chain: first.chain };
  if (!isHttps) addIssue('no-https', { where: finalUrl.href, evidence: { text: httpsFailed ? `HTTPS connection failed: ${httpsFailed}` : 'The site ends up on an http:// address.' } });
  try {
    const plain = new URL(finalUrl.href);
    plain.protocol = 'http:';
    plain.pathname = '/';
    plain.search = '';
    if (plain.port === '443') plain.port = '';
    if (isHttps && opts.httpPort) plain.port = String(opts.httpPort);
    const r = await req(plain.href, { noBody: true, timeoutMs: 8000 });
    const loc = r.headers.location ? new URL(r.headers.location, plain.href) : null;
    httpsInfo.httpRedirect = { status: r.status, location: loc ? loc.href : null };
    evaluated.add('redirect');
    if (isHttps && !(r.status >= 300 && r.status < 400 && loc && loc.protocol === 'https:')) {
      addIssue('http-no-redirect', { where: plain.href, evidence: { text: `http:// answers with status ${r.status}${loc ? ` and sends visitors to ${loc.href}` : ''}` } });
    }
  } catch (e) {
    httpsInfo.httpRedirect = { error: e.code || e.message };
    if (isHttps) evaluated.add('redirect'); // port 80 closed: nothing to redirect, nothing to fix
  }
  step('https', 'done');

  // 3. pages
  step('pages', 'start');
  let robots = parseRobots('');
  try {
    const r = await req(`${finalUrl.origin}/robots.txt`, { maxBytes: 256 * 1024, timeoutMs: 8000, accept: 'text/plain,*/*' });
    if (r.status === 200 && !/html/i.test(r.headers['content-type'] || '')) robots = parseRobots(r.body.toString('utf8'));
  } catch {
    /* no robots.txt */
  }
  const sitemapUrls = [];
  const sitemapSources = robots.sitemaps.length ? robots.sitemaps.slice(0, 3) : [`${finalUrl.origin}/sitemap.xml`, `${finalUrl.origin}/sitemap_index.xml`, `${finalUrl.origin}/wp-sitemap.xml`];
  const smSeen = new Set();
  const readSitemap = async (u, depth) => {
    if (smSeen.has(u) || smSeen.size > 8 || sitemapUrls.length > 500 || Date.now() > deadline) return;
    smSeen.add(u);
    let r;
    try {
      const su = new URL(u);
      if (su.hostname.toLowerCase() !== siteHostname) return;
      r = await req(su.href, { maxBytes: 4 * 1024 * 1024, timeoutMs: 10000, accept: 'application/xml,text/xml,*/*' });
    } catch {
      return;
    }
    if (r.status !== 200) return;
    const xml = r.body.toString('utf8');
    const list = locs(xml);
    if (/<sitemapindex/i.test(xml)) {
      if (depth < 1) for (const child of list.slice(0, 4)) await readSitemap(child, depth + 1);
    } else sitemapUrls.push(...list.slice(0, 500));
  };
  for (const s of sitemapSources) {
    await readSitemap(s, 0);
    if (sitemapUrls.length) break;
  }

  const pages = [];
  let skippedByRobots = 0;
  const queued = new Set();
  const queue = [];
  const canon = (u) => {
    try {
      const x = new URL(u);
      x.hash = '';
      return x.href;
    } catch {
      return null;
    }
  };
  const enqueue = (u) => {
    const c = canon(u);
    if (!c || queued.has(c)) return;
    const x = new URL(c);
    if (x.hostname.toLowerCase() !== siteHostname || x.protocol !== finalUrl.protocol) return;
    if (NON_HTML.test(x.pathname) || /\/(wp-json|feed|xmlrpc\.php|wp-admin|wp-login\.php|cart|checkout|logout|signout|sign-out)(\/|$)/i.test(x.pathname)) return;
    queued.add(c);
    if (!robots.allowed(x.pathname + x.search)) {
      skippedByRobots++;
      return;
    }
    queue.push(c);
  };
  const addPage = (res) => {
    const ct = res.headers['content-type'] || '';
    const text = res.body.toString('utf8');
    if (!/html/i.test(ct) && !/^\s*<(!doctype html|html)/i.test(text)) return null;
    const info = readPage(text, res.url);
    const page = { url: res.url, status: res.status, headers: res.headers, setCookie: res.setCookie, html: text, info, title: info.title, truncated: res.truncated };
    pages.push(page);
    return page;
  };
  queued.add(canon(first.url));
  const firstPage = addPage(first);
  if (!firstPage) throw new ScanError(`${finalUrl.href} did not return a web page (content type ${first.headers['content-type'] || 'unknown'}).`);
  // Alternate links from the home page with sitemap entries, so different kinds of page get checked.
  const homeLinks = firstPage.info.links;
  for (let i = 0; i < Math.max(homeLinks.length, sitemapUrls.length); i++) {
    if (homeLinks[i]) enqueue(homeLinks[i]);
    if (sitemapUrls[i]) enqueue(sitemapUrls[i]);
  }
  while (queue.length && pages.length < maxPages && Date.now() < deadline) {
    const batch = queue.splice(0, Math.min(3, maxPages - pages.length));
    const results = await pool(batch, 3, async (u) => {
      try {
        const r = await follow(u, { maxRedirects: 3 });
        if (new URL(r.url).hostname.toLowerCase() !== siteHostname) return null;
        return r;
      } catch {
        return null;
      }
    });
    for (const r of results) {
      if (!r || pages.length >= maxPages) continue;
      if (pages.some((p) => p.url === r.url)) continue;
      const p = addPage(r);
      if (p && p.status < 400) for (const l of p.info.links) enqueue(l);
    }
  }
  if (Date.now() >= deadline) limits.push('The scan reached its time limit, so fewer pages were read than planned.');
  if (skippedByRobots) limits.push(`${skippedByRobots} pages were skipped because robots.txt asks crawlers not to visit them.`);
  step('pages', 'done', `${pages.length} page${pages.length === 1 ? '' : 's'}`);

  // Headers, cookies and page content, per page, merged per fix.
  const okPages = pages.filter((p) => p.status >= 200 && p.status < 300);
  const okUrls = new Set(okPages.map((p) => p.url));
  const headerTable = {};
  for (const p of okPages) {
    const https = p.url.startsWith('https:');
    const { issues, table } = C.headerIssues(p.headers, https);
    for (const [k, v] of Object.entries(table)) {
      const row = headerTable[k] || (headerTable[k] = { ok: 0, weak: 0, missing: 0, values: new Map() });
      row[v]++;
    }
    for (const [key, , header] of C.HEADER_ROWS) {
      const v = key === 'banner' ? [p.headers.server && `Server: ${p.headers.server}`, p.headers['x-powered-by'] && `X-Powered-By: ${p.headers['x-powered-by']}`].filter(Boolean).join('  ') : p.headers[header];
      if (v && headerTable[key]) headerTable[key].values.set(v, (headerTable[key].values.get(v) || 0) + 1);
    }
    for (const i of issues) addIssue(i.id, { where: p.url, evidence: i.evidence ? { text: i.evidence } : undefined });
    for (const c of C.cookieIssues(p.setCookie, https)) addIssue(c.id, { where: c.name, severity: c.severity, evidence: { text: `${c.name} (first seen on ${p.url})` } });
    for (const c of C.contentIssues(p, p.info)) addIssue(c.id, { where: p.url, evidence: { where: p.url, text: c.evidence } });
  }
  for (const k of ['hsts', 'csp', 'framing', 'nosniff', 'referrer', 'permissions', 'banner']) if (okPages.length && (k !== 'hsts' || isHttps)) evaluated.add(k);
  if (okPages.length) ['cookies', 'cookies-httponly', 'mixed', 'forms', 'sri'].forEach((k) => evaluated.add(k));
  if (okPages.some((p) => p.info.generator)) evaluated.add('banner');

  // 4. code the pages load
  step('code', 'start');
  const allScripts = new Map();
  for (const p of pages) for (const s of p.info.scripts) if (s.url && !allScripts.has(s.url)) allScripts.set(s.url, s);
  const ownScripts = [...allScripts.keys()].filter((u) => {
    try {
      return sameSite(new URL(u).hostname.toLowerCase());
    } catch {
      return false;
    }
  });
  const assets = [];
  await pool(ownScripts.slice(0, opts.maxScripts ?? 25), 3, async (u) => {
    if (Date.now() > deadline) return;
    try {
      const r = await req(u, { maxBytes: 6 * 1024 * 1024, timeoutMs: 15000, accept: '*/*' });
      if (r.status === 200) assets.push({ url: r.url, text: r.body.toString('utf8') });
    } catch {
      /* unreachable script */
    }
  });
  const codeKeys = new Set();
  const malwareKeys = new Set();
  const homeText = pages.map((p) => p.html).join('\n').slice(0, 200000);
  const inspect = (path, text, small) =>
    inspectFile({ path, text, binary: false, size: text.length }, (file, add) => {
      secrets(file, add);
      C.platformRule(file, add);
      malware(file, add, { site: true, small, pageText: homeText });
    });
  const codeSources = [...pages.map((p) => ({ url: p.url, text: p.html, page: true })), ...assets];
  for (const p of pages) for (const s of p.info.scripts) if (s.inline && s.inline.trim()) codeSources.push({ url: p.url, text: s.inline, small: true });
  for (const src of codeSources) {
    for (const f of inspect(src.url, src.text, src.small)) {
      if (f.softened) continue;
      const ev = { where: src.url, text: f.snippet || f.title };
      if (f.category === 'malware') {
        if (f._key && malwareKeys.has(f._key)) continue;
        if (f._key) malwareKeys.add(f._key);
        else if (malwareKeys.has(f.id)) continue;
        else malwareKeys.add(f.id);
        addIssue(f.id, { where: src.url, severity: f.severity, title: f.title, detail: f.detail, fix: f.fix, evidence: { ...ev } });
        continue;
      }
      if (f._key && codeKeys.has(f._key)) continue;
      if (f._key) codeKeys.add(f._key);
      if (f.category === 'platform') addIssue(f.id, { where: src.url, evidence: { ...ev, label: f.title } });
      else if (f.id === 'google-api-key') addIssue('public-firebase-key', { where: src.url, evidence: { ...ev, label: 'Google API key' } });
      else if (C.SECRET_MAP[f.id]) addIssue('secret-in-code', { where: src.url, severity: C.SECRET_MAP[f.id], evidence: { ...ev, label: f.title } });
    }
  }
  evaluated.add('service-keys');
  evaluated.add('secrets');

  // Libraries: from script addresses (any site) and from banners in the site's own scripts.
  const libs = new Map();
  const addLib = (l, where) => {
    const k = `${l.name}@${l.version}`;
    const e = libs.get(k) || { name: l.name, version: l.version, where: new Set(), bundledBy: l.bundledBy || null };
    e.where.add(where);
    libs.set(k, e);
  };
  for (const u of allScripts.keys()) for (const l of C.libsFromUrl(u)) addLib(l, u);
  for (const a of assets) for (const l of C.libsFromCode(a.text)) addLib(l, a.url);
  for (const p of pages) for (const s of p.info.scripts) if (s.inline) for (const l of C.libsFromCode(s.inline)) addLib(l, p.url);
  step('code', 'done', `${assets.length} script${assets.length === 1 ? '' : 's'} read`);

  // Third parties
  const third = new Map();
  for (const p of pages) {
    const items = [
      ...p.info.scripts.filter((s) => s.url).map((s) => ['script', s.url]),
      ...p.info.frames.map((f) => ['frame', f.url]),
      ...p.info.stylesheets.map((s) => ['style', s.url]),
    ];
    for (const [kind, u] of items) {
      let h;
      try {
        h = new URL(u).hostname.toLowerCase();
      } catch {
        continue;
      }
      if (sameSite(h)) continue;
      const e = third.get(h) || { domain: h, name: (THIRD_PARTY_NAMES.find(([re]) => re.test(h)) || [])[1] || null, kinds: new Set(), pages: new Set() };
      e.kinds.add(kind);
      e.pages.add(p.url);
      third.set(h, e);
    }
  }

  // 5. tls
  let tlsResult = null;
  if (isHttps) {
    step('tls', 'start');
    try {
      tlsResult = await checkDomain(siteHost, { lookup: makeLookup(policy), testLegacy: true, ca: opts.ca, timeoutMs: 8000 });
    } catch (e) {
      tlsResult = { reachable: false, error: e.code || e.message };
    }
    if (tlsResult && tlsResult.reachable) {
      ['cert', 'cert-expiry', 'tls13', 'legacy-tls'].forEach((k) => evaluated.add(k));
      const c = tlsResult.certificate || {};
      if (!tlsResult.trusted) addIssue('cert-untrusted', { where: siteHostname, evidence: { text: (tlsResult.findings.find((f) => /not trusted/.test(f.title)) || {}).title || 'not trusted' } });
      else if (c.daysLeft !== null && c.daysLeft < 15) addIssue('cert-expiring', { where: siteHostname, evidence: { text: `Expires on ${c.validTo} (${c.daysLeft} days)` } });
      if (!tlsResult.protocols.tls13) addIssue('no-tls13', { where: siteHostname });
      if (tlsResult.protocols.legacy) addIssue('legacy-tls', { where: siteHostname, evidence: { text: `Accepted: ${tlsResult.protocols.legacy}` } });
      if (tlsResult.postQuantum.tested) {
        evaluated.add('pq');
        if (!tlsResult.postQuantum.hybridKeyExchange) addIssue('no-pq', { where: siteHostname, evidence: { text: `Key exchange used: ${(tlsResult.negotiated && tlsResult.negotiated.group) || 'classical'}` } });
      } else limits.push('The post-quantum key exchange could not be tested from this server (its TLS library lacks ML-KEM).');
      step('tls', 'done', tlsResult.postQuantum.hybridKeyExchange ? 'post-quantum ready' : null);
    } else step('tls', 'error', 'could not complete the TLS handshake');
  } else step('tls', 'skip', 'no HTTPS');

  // 6. dns
  const dnsInfo = { checked: false };
  if (apex && !opts.skipDns) {
    step('dns', 'start');
    try {
      const [txt, dm, a, caa, mx] = await Promise.all([
        resolver(apex, 'TXT'), resolver(`_dmarc.${apex}`, 'TXT'), resolver(apex, 'A'), resolver(apex, 'CAA'), resolver(apex, 'MX'),
      ]);
      dnsInfo.checked = true;
      const spf = txt.answers.filter((x) => x.type === 16).map((x) => txtValue(x.data)).filter((v) => /^v=spf1(\s|$)/i.test(v));
      const dmarc = dm.answers.filter((x) => x.type === 16).map((x) => txtValue(x.data)).find((v) => /^v=DMARC1/i.test(v)) || null;
      // "0 ." is a null MX: the domain states it receives no email (RFC 7505).
      const mxHosts = mx.answers.filter((x) => x.type === 15).map((x) => x.data.trim().split(/\s+/).pop().replace(/\.$/, ''));
      dnsInfo.nullMx = mxHosts.length > 0 && mxHosts.every((m) => m === '');
      dnsInfo.mx = mxHosts.filter(Boolean);
      dnsInfo.spf = spf;
      dnsInfo.dmarc = dmarc;
      dnsInfo.dnssec = a.ad;
      dnsInfo.caa = caa.answers.filter((x) => x.type === 257).map((x) => x.data);
      ['spf', 'dmarc', 'dnssec', 'caa'].forEach((k) => evaluated.add(k));
      const where = apex;
      if (!spf.length) addIssue('spf-missing', { where, fix: dnsInfo.mx.length ? 'Add one TXT record listing the servers that send your email. Your email provider gives the exact value.' : 'This domain receives no email: add the TXT record v=spf1 -all so no server can send email as it.' });
      else if (spf.length > 1) addIssue('spf-multiple', { where, evidence: { text: spf.join('  |  ') } });
      else if (/(^|\s)\+all\b/i.test(spf[0])) addIssue('spf-open', { where, evidence: { text: spf[0] } });
      else if (!/(^|\s)[-~]all\b|redirect=/i.test(spf[0])) addIssue('spf-soft', { where, evidence: { text: spf[0] } });
      if (!dmarc) addIssue('dmarc-missing', { where: `_dmarc.${apex}`, fix: 'Add a TXT record at _dmarc with a DMARC policy. Start with p=none and a report address, then tighten it.' });
      else if (/\bp\s*=\s*none\b/i.test(dmarc)) addIssue('dmarc-none', { where: `_dmarc.${apex}`, evidence: { text: dmarc } });
      if (a.status === 0 && !a.ad) addIssue('dnssec-off', { where });
      if (!dnsInfo.caa.length) addIssue('caa-missing', { where, fix: 'Add a CAA record naming the certificate authority you use.' });
      step('dns', 'done');
    } catch (e) {
      dnsInfo.error = e.code || e.message;
      step('dns', 'error', 'DNS lookups failed');
      limits.push('Domain and email records could not be checked (the DNS service did not answer).');
    }
  } else step('dns', 'skip', apex ? null : 'IP address, no domain');

  // 7. subdomains from certificate transparency logs
  const subInfo = { source: null, total: 0, names: [] };
  if (apex && !opts.skipSubdomains) {
    step('subdomains', 'start');
    let names = null;
    try {
      const j = await fetchJson(`https://crt.sh/?q=${encodeURIComponent(`%.${apex}`)}&output=json`, { timeoutMs: 20000, maxBytes: 20 * 1024 * 1024 });
      names = j.flatMap((e) => String(e.name_value || '').split('\n'));
      subInfo.source = 'crt.sh';
    } catch {
      try {
        const j = await fetchJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(apex)}&include_subdomains=true&expand=dns_names`, { timeoutMs: 15000 });
        names = j.flatMap((e) => e.dns_names || []);
        subInfo.source = 'Cert Spotter';
      } catch {
        names = null;
      }
    }
    if (names) {
      const clean = [...new Set(names.map((n) => n.trim().toLowerCase().replace(/^\*\./, '')).filter((n) => n && (n === apex || n.endsWith(`.${apex}`)) && /^[a-z0-9.-]+$/.test(n)))].sort();
      subInfo.total = clean.length;
      subInfo.names = clean.slice(0, 300).map((name) => ({ name }));
      evaluated.add('subdomains');
      const toCheck = clean.filter((n) => n !== apex).slice(0, 25);
      await pool(toCheck, 5, async (name) => {
        if (Date.now() > deadline) return;
        try {
          const r = await resolver(name, 'A');
          const cname = r.answers.find((x) => x.type === 5);
          const entry = subInfo.names.find((x) => x.name === name);
          if (cname && entry) entry.cname = cname.data.replace(/\.$/, '');
          if (r.status === 3 && cname) {
            if (entry) entry.dangling = true;
            const target = cname.data.replace(/\.$/, '');
            const risky = /(github\.io|herokuapp\.com|herokudns\.com|azurewebsites\.net|cloudapp\.net|trafficmanager\.net|s3[.-][\w.-]*amazonaws\.com|elasticbeanstalk\.com|netlify\.app|vercel\.app|surge\.sh|bitbucket\.io|ghost\.io|myshopify\.com|readme\.io|pantheonsite\.io|fly\.dev|web\.app|firebaseapp\.com|wpengine\.com|zendesk\.com|unbouncepages\.com)$/i.test(target);
            addIssue('dangling-cname', { where: name, severity: risky ? 'high' : undefined, evidence: { text: `${name} → ${target} (does not exist)` } });
          }
        } catch {
          /* lookup failed */
        }
      });
      step('subdomains', 'done', `${clean.length} found`);
    } else {
      step('subdomains', 'error', 'certificate logs did not answer');
      limits.push('Subdomains could not be listed (the certificate transparency services did not answer).');
    }
  } else step('subdomains', 'skip');

  // 8. libraries vs the OSV vulnerability database
  const libList = [...libs.values()];
  if (libList.length && !opts.skipLibraries) {
    step('libraries', 'start');
    try {
      const batch = await fetchJson('https://api.osv.dev/v1/querybatch', {
        body: { queries: libList.map((l) => ({ package: { name: l.name, ecosystem: 'npm' }, version: l.version })) },
        timeoutMs: 15000,
      });
      const ids = new Set();
      (batch.results || []).forEach((r, i) => {
        libList[i].vulnIds = (r.vulns || []).map((v) => v.id);
        libList[i].vulnIds.forEach((id) => ids.add(id));
      });
      const details = new Map();
      await pool([...ids].slice(0, 60), 5, async (id) => {
        try {
          details.set(id, await fetchJson(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { timeoutMs: 10000 }));
        } catch {
          /* detail unavailable */
        }
      });
      evaluated.add('libraries');
      for (const l of libList) {
        const vulns = (l.vulnIds || []).map((id) => details.get(id) || { id }).filter(Boolean);
        // The same problem is often listed under several ids: keep one per CVE.
        const seen = new Set();
        l.vulns = [];
        for (const v of vulns) {
          const key = (v.aliases || []).find((a) => a.startsWith('CVE-')) || v.id;
          if (seen.has(key)) continue;
          seen.add(key);
          const sev = String((v.database_specific && v.database_specific.severity) || '').toUpperCase();
          let fixed = null;
          for (const aff of v.affected || []) {
            if (!aff.package || aff.package.name !== l.name) continue;
            for (const rg of aff.ranges || []) {
              for (const ev of rg.events || []) {
                if (ev.fixed && C.compareVersions(ev.fixed, l.version) > 0 && (!fixed || C.compareVersions(ev.fixed, fixed) < 0)) fixed = ev.fixed;
              }
            }
          }
          l.vulns.push({ id: key, summary: v.summary || null, severity: sev || null, fixed });
        }
        if (!l.vulns.length) continue;
        const worst = l.vulns.some((v) => v.severity === 'CRITICAL' || v.severity === 'HIGH') ? 'high' : l.vulns.some((v) => v.severity === 'MODERATE' || !v.severity) ? 'medium' : 'low';
        const upgrade = l.vulns.map((v) => v.fixed).filter(Boolean).sort(C.compareVersions).pop();
        const id = `vulnerable-library:${l.name}`;
        found.set(id, {
          id,
          ...C.ISSUES['vulnerable-library'],
          severity: worst,
          title: `${libLabel(l.name)} ${l.version} has ${l.vulns.length} known vulnerabilit${l.vulns.length === 1 ? 'y' : 'ies'}`,
          detail: `Problems listed in the public vulnerability database for this version: ${l.vulns.slice(0, 3).map((v) => v.summary || v.id).join('; ')}${l.vulns.length > 3 ? '; and more' : ''}.`,
          fix: l.bundledBy === 'WordPress'
            ? `This copy ships with WordPress: update WordPress, or check that a plugin is not forcing an old ${libLabel(l.name)}.`
            : `Update ${libLabel(l.name)}${upgrade ? ` to ${upgrade} or newer` : ' to the latest version'}.`,
          affected: new Set([...l.where].slice(0, 5)),
          evidence: l.vulns.slice(0, 8).map((v) => ({ text: `${v.id}${v.summary ? `: ${v.summary}` : ''}${v.fixed ? ` (fixed in ${v.fixed})` : ''}` })),
        });
      }
      step('libraries', 'done', `${libList.length} identified`);
    } catch {
      step('libraries', 'error', 'the vulnerability database did not answer');
      limits.push('Libraries were identified but could not be checked against the vulnerability database.');
    }
  } else {
    if (!libList.length) evaluated.add('libraries');
    step('libraries', libList.length ? 'skip' : 'done', libList.length ? null : 'none identified');
  }

  // 8b. malware, phishing lists, wallet safety, look-alike and domain registration
  step('threats', 'start');
  const codeTexts = [
    ...pages.map((p) => ({ url: p.url, text: p.html })),
    ...assets.map((a) => ({ url: a.url, text: a.text, external: !sameSite(hostFromUrl(a.url)) })),
  ];
  for (const p of pages) for (const s of p.info.scripts) if (s.inline && s.inline.trim()) codeTexts.push({ url: p.url, text: s.inline });

  // Hosts to compare against the public lists: the site, and everything the pages pull in.
  const resourceHosts = new Map(); // host -> { kinds:Set, where }
  const linkHosts = new Map();
  for (const p of pages) {
    const add = (map, kind, u) => {
      const h = hostFromUrl(u);
      if (!h || sameSite(h)) return;
      const e = map.get(h) || { host: h, kinds: new Set(), where: u };
      e.kinds.add(kind);
      map.set(h, e);
    };
    for (const s of p.info.scripts) if (s.url) add(resourceHosts, 'script', s.url);
    for (const f of p.info.frames) add(resourceHosts, 'frame', f.url);
    for (const l of p.info.links) add(linkHosts, 'link', l);
  }

  let intel = null;
  try {
    intel = opts.intel || (await loadIntel({ fetchText: opts.fetchText, env: opts.env, cacheDir: opts.intelDir, fetchJson: opts.fetchJson ? (u, o) => opts.fetchJson(u, o || {}) : undefined }));
  } catch {
    /* lists unavailable: the rest of this phase still runs */
  }
  if (intel) {
    evaluated.add('blocklists');
    const self = intel.lookup(siteHostname) || (apex && intel.lookup(apex));
    if (self) addIssue('site-listed', { where: siteHostname, evidence: { text: `Listed by: ${self.lists.join(', ')}${self.matched !== siteHostname ? ` (as ${self.matched})` : ''}` } });
    for (const { host, kinds, where } of resourceHosts.values()) {
      const hit = intel.lookup(host);
      if (hit) addIssue('listed-resource', { where, evidence: { text: `${[...kinds].join(' and ')} from ${host}, listed by ${hit.lists.join(', ')}` } });
    }
    let listedLinks = 0;
    for (const { host } of linkHosts.values()) if (intel.lookup(host)) listedLinks++;
    if (listedLinks) addIssue('listed-link', { where: siteHostname, evidence: { text: `${listedLinks} link${listedLinks === 1 ? '' : 's'} to listed domain${listedLinks === 1 ? '' : 's'}` } });
    // Optional keyed services (URLhaus, Safe Browsing): only run when a key is set.
    if (intel.remote && intel.remote.length) {
      const hosts = [siteHostname, ...resourceHosts.keys()].slice(0, 50);
      for (const svc of intel.remote) {
        try {
          for (const hit of await svc.run(hosts)) {
            const id = hit.host === siteHostname ? 'site-listed' : 'listed-resource';
            addIssue(id, { where: hit.host, evidence: { text: `${hit.list}: ${hit.threat || `${hit.online} active malware URL${hit.online === 1 ? '' : 's'}`}` } });
          }
        } catch {
          /* service skipped */
        }
      }
    }
  } else limits.push('Public phishing and malware lists could not be loaded, so that check was skipped.');

  // Scripts from the polyfill.io / Funnull network.
  for (const { host, where } of resourceHosts.values()) if (T.badScriptHost(host)) addIssue('bad-cdn', { where, evidence: { text: host } });
  evaluated.add('injected');
  evaluated.add('redirects');

  // Hacked-site signs in each page's markup.
  for (const p of okPages) {
    for (const s of T.pageSigns(p, sameSite)) {
      addIssue(s.id, { where: p.url, severity: s.severity, evidence: { where: p.url, text: s.evidence } });
    }
  }

  // Look-alike of a well-known brand (skip the site's own apex and plain sameSite).
  evaluated.add('lookalike');
  const look = apex ? T.lookalike(siteHostname, opts.extraBrands) : null;
  if (look && look.level === 'strong') addIssue('lookalike-domain', { where: siteHostname, detail: `The address ${siteHostname} resembles ${look.brand} (${look.how}). Scam sites copy well-known names to fool visitors into connecting wallets or signing in. This may be a coincidence or a legitimate related site.`, evidence: { text: `${siteHostname} vs ${look.brand}` } });

  // Wallet connection stack and how it is loaded.
  const ownScriptTags = [];
  for (const p of pages) for (const s of p.info.scripts) if (s.url) ownScriptTags.push(s);
  const wallet = T.walletStack(codeTexts, ownScriptTags);
  const connectsWallets = wallet.stack.length > 0;
  for (const w of wallet.stack) {
    const bad = w.version && require('../rules/malware').knownBad(w.pkg, w.version);
    if (bad) addIssue('malicious-library', { where: w.name, severity: 'critical', title: `${w.name} ${w.version} is a version published by attackers`, detail: `This exact version carried a wallet drainer or key stealer (${bad.what}). Any visitor who used the site while it was live may have lost funds.`, fix: `Update ${w.pkg} to a safe version immediately, rebuild, redeploy, purge CDN caches, and warn your users.`, evidence: { text: `${w.pkg}@${w.version}` } });
    if (w.how.includes('cdn-floating')) addIssue('wallet-cdn-unpinned', { where: w.name, evidence: { text: `${w.name} from ${[...w.where][0]}` } });
  }
  for (const rl of wallet.runtimeLoads) addIssue('wallet-runtime-cdn', { where: rl.lib, evidence: { where: rl.where, text: rl.url } });
  if (connectsWallets) {
    evaluated.add('wallet');
    // A dapp with no script-src policy is the usual way front-end drainers get injected.
    const cspOk = okPages.some((p) => {
      const d = C.parseCsp(p.headers['content-security-policy'] || '');
      return d['script-src'] || d['script-src-elem'] || d['default-src'];
    });
    if (!cspOk && isHttps) addIssue('dapp-no-csp', { where: siteHostname });
    if (wallet.stack.some((w) => ['walletconnect', 'reown'].includes(w.id))) addIssue('walletconnect-domains', { where: siteHostname });
  }
  // Floating-version public-CDN scripts (any library, not only wallets).
  for (const f of T.floatingCdnScripts(ownScriptTags)) addIssue('cdn-floating', { where: f.url, evidence: { text: `${f.name}${f.requested ? `@${f.requested}` : ' (no version)'}` } });

  // Domain registration (RDAP). Only for real domains, and best-effort.
  if (apex && !opts.skipRegistrar) {
    try {
      const rd = T.rdapInfo(await getJson(`https://rdap.org/domain/${encodeURIComponent(apex)}`, { timeoutMs: 12000, maxBytes: 1024 * 1024 }));
      if (rd) {
        evaluated.add('registrar');
        report_rdap = rd;
        if (!rd.locked) addIssue('domain-unlocked', { where: apex });
        if (rd.expires) {
          const days = Math.round((Date.parse(rd.expires) - Date.now()) / 86400000);
          if (days >= 0 && days < 30) addIssue('domain-expiring', { where: apex, evidence: { text: `Expires ${rd.expires.slice(0, 10)} (${days} days)` } });
        }
        if (rd.registered && connectsWallets) {
          const ageDays = Math.round((Date.now() - Date.parse(rd.registered)) / 86400000);
          if (ageDays >= 0 && ageDays < 45) addIssue('domain-new-wallet', { where: apex, evidence: { text: `Registered ${rd.registered.slice(0, 10)} (${ageDays} days ago)` } });
        }
      }
    } catch {
      limits.push('The domain registration (RDAP) could not be checked.');
    }
  }
  // Forms that accept file uploads (listed for everyone; the active test is an owner check).
  const uploadForms = [];
  for (const p of okPages) for (const f of p.info.forms) if (f.files && f.files.length) uploadForms.push({ page: p.url, action: f.action, files: f.files, enctype: f.enctype, fields: f.fields, captcha: f.captcha, method: f.method });
  if (uploadForms.length && !opts.deep) {
    addIssue('upload-forms', { where: uploadForms[0].page, evidence: uploadForms.slice(0, 5).map((u) => ({ text: `${u.files.map((x) => x.name || 'file').join(', ')}${u.files[0].accept ? ` (accepts ${u.files[0].accept})` : ''} on ${u.page}` })) });
    evaluated.add('uploads');
  }
  step('threats', 'done', connectsWallets ? 'wallet connection found' : null);

  // 9. owner checks
  if (opts.deep) {
    step('owner', 'start');
    for (const f of await probeFiles(finalUrl.origin, req)) {
      const ev = f.names ? `${f.path}: holds ${f.names.join(', ')}` : f.count ? `${f.path}: lists ${f.count} user${f.count === 1 ? '' : 's'}` : f.path;
      addIssue(f.issue, { where: `${finalUrl.origin}${f.path}`, evidence: { text: ev } });
    }
    evaluated.add('exposed-files');
    const texts = [...pages.map((p) => p.html), ...assets.map((a) => a.text)];
    const sb = findSupabase(texts);
    for (const project of sb.projects.slice(0, 3)) {
      const r = await probeSupabase(project, sb.tables, req, opts.supabaseUrlFor);
      for (const o of r.open) {
        addIssue('open-supabase-table', {
          where: `${o.table} (${o.rows.toLocaleString('en-US')} rows)`,
          severity: SENSITIVE_TABLE.test(o.table) ? 'critical' : 'medium',
          evidence: { text: `${r.ref}: table "${o.table}" returns a count of ${o.rows.toLocaleString('en-US')} rows to anyone with the public key` },
        });
      }
    }
    const fb = await probeFirebase(texts, req, opts.firebaseUrlFor);
    for (const o of fb.open) addIssue('open-firebase-rtdb', { where: o.url, evidence: { text: `${o.url}: ${o.keys} top-level entries readable without signing in` } });
    evaluated.add('open-database');

    // Upload test: only when the owner opted in (deep + a separate consent flag), and only on forms
    // that already accept files. Each form gets harmless, clearly-labelled probe files.
    if (opts.uploadTest && uploadForms.length) {
      evaluated.add('uploads');
      for (const form of uploadForms.slice(0, 3)) {
        const r = await probeUploads(form, finalUrl.origin, { req, follow, origin: finalUrl.origin, sameSite });
        for (const o of r.findings) addIssue(o.id, { where: o.where || form.action || form.page, severity: o.severity, evidence: { text: o.text } });
      }
    } else if (uploadForms.length) {
      addIssue('upload-forms', { where: uploadForms[0].page, evidence: uploadForms.slice(0, 5).map((u) => ({ text: `${u.files.map((x) => x.name || 'file').join(', ')}${u.files[0].accept ? ` (accepts ${u.files[0].accept})` : ''} on ${u.page}` })) });
      evaluated.add('uploads');
      limits.push('Upload forms were listed but not tested. Add &upload=1 when running the owner check to try a harmless test upload.');
    }
    step('owner', 'done', `${sb.projects.length + fb.checked ? `${sb.projects.length} Supabase project${sb.projects.length === 1 ? '' : 's'}, ${fb.checked} Firebase database${fb.checked === 1 ? '' : 's'} checked` : 'no database keys in the code'}`);
  } else step('owner', 'skip', 'for verified owners');

  // 10. report
  step('report', 'start');
  const findings = [...found.values()].map((f) => {
    const affected = [...f.affected];
    const pageScoped = okPages.length > 1 && affected.length > 0 && ['Headers', 'Page content'].includes(SECTIONS[f.check]) && affected.every((a) => okUrls.has(a));
    return {
      id: f.id,
      check: f.check,
      section: SECTIONS[f.check] || 'Other',
      severity: f.severity,
      title: f.title,
      detail: f.detail,
      fix: f.fix,
      fixKey: f.fixKey || null,
      affected: affected.slice(0, 12),
      affectedTotal: affected.length,
      scope: pageScoped ? (affected.length >= okPages.length ? `all ${okPages.length} pages checked` : `${affected.length} of ${okPages.length} pages checked`) : null,
      evidence: f.evidence,
      points: 0,
    };
  });
  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || b.affectedTotal - a.affectedTotal || a.title.localeCompare(b.title));
  let lowSpent = 0;
  for (const f of findings) {
    let w = WEIGHTS[f.severity] || 0;
    if (f.severity === 'low') {
      w = Math.min(w, LOW_CAP - lowSpent);
      lowSpent += w;
    }
    f.points = w;
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + f.points, 0));
  let grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  if (counts.critical) grade = 'F';
  else if (counts.high && 'AB'.includes(grade)) grade = 'C';

  const checks = C.CHECKS.map(([id, label]) => {
    const mine = findings.filter((f) => f.check === id);
    const real = mine.filter((f) => f.severity !== 'info');
    let status = 'skip';
    if (real.length) status = real.map((f) => f.severity).sort((a, b) => rank(a) - rank(b))[0];
    else if (mine.length) status = 'note';
    else if (evaluated.has(id)) status = 'pass';
    return { id, label, section: SECTIONS[id], status };
  });

  const hosting = detectHostingFromPages(pages);
  const apps = C.detectApps(firstPage.html, firstPage.headers, [...allScripts.keys()]);
  const missingHeaderKeys = new Set(findings.filter((f) => f.fixKey && ['hsts', 'framing', 'nosniff', 'referrer', 'permissions'].includes(f.fixKey)).map((f) => f.fixKey));
  const dnsState = {
    mx: dnsInfo.mx && dnsInfo.mx.length > 0,
    spf: found.has('spf-missing') ? 'missing' : 'ok',
    dmarc: found.has('dmarc-missing') ? 'missing' : 'ok',
    caa: found.has('caa-missing') ? 'missing' : 'ok',
    issuer: caDomain(tlsResult && tlsResult.certificate && tlsResult.certificate.issuer),
  };

  const report = {
    tool: 'vaglio',
    version: pkg.version,
    schema: 1,
    kind: 'site',
    deep: !!opts.deep,
    target: String(input).trim(),
    url: finalUrl.href,
    host: siteHostname,
    apex,
    scannedAt: new Date(started).toISOString(),
    ms: Date.now() - started,
    score,
    grade,
    counts,
    toFix: findings.filter((f) => f.severity !== 'info').length,
    findings,
    checks,
    platform: { hosting, apps },
    headers: C.HEADER_ROWS.filter(([k]) => headerTable[k]).map(([k, label]) => {
      const row = headerTable[k];
      const top = [...row.values.entries()].sort((a, b) => b[1] - a[1])[0];
      return { key: k, label, ok: row.ok, weak: row.weak, missing: row.missing, total: okPages.length, value: top ? top[0].slice(0, 300) : null };
    }),
    https: httpsInfo,
    tls: tlsResult && tlsResult.reachable
      ? { protocols: tlsResult.protocols, negotiated: tlsResult.negotiated, postQuantum: tlsResult.postQuantum, certificate: tlsResult.certificate, trusted: tlsResult.trusted }
      : null,
    dns: dnsInfo,
    registration: report_rdap,
    subdomains: subInfo,
    wallet: { connects: connectsWallets, stack: wallet.stack.map((w) => ({ id: w.id, name: w.name, version: w.version, how: w.how })) },
    intelSources: intel ? intel.status : null,
    libraries: libList.map((l) => ({ name: libLabel(l.name), package: l.name, version: l.version, bundledBy: l.bundledBy, vulns: l.vulns || null, where: [...l.where].slice(0, 3) })),
    thirdParties: [...third.values()]
      .map((t) => ({ domain: t.domain, name: t.name, kinds: [...t.kinds], pages: t.pages.size }))
      .sort((a, b) => b.pages - a.pages || a.domain.localeCompare(b.domain)),
    pages: pages.map((p) => ({ url: p.url, status: p.status, title: p.title })),
    fixPlan: {
      headers: headerFixes(missingHeaderKeys, hosting, apps),
      dns: apex ? dnsFixes(apex, dnsState) : {},
    },
    limits: [
      `Pages are found from the home page links and the sitemap, up to ${maxPages} per scan.`,
      'Pages are read as delivered, not run: scripts added later by tag managers or apps are not seen.',
      opts.deep
        ? 'Owner checks were run: a fixed list of file addresses was requested, and database tables were asked for their row count only. No row or file content was copied.'
        : 'Nothing is submitted, guessed or attacked. Files that should be private and open databases are only checked for verified owners.',
      ...limits,
    ],
  };
  report.summary = { text: ruleSummary(report), ai: false };
  if (opts.ai && opts.ai.apiKey) {
    const text = await aiSummary(report, opts.ai).catch(() => null);
    if (text) report.summary = { text, ai: true, model: opts.ai.model };
  }
  for (const a of Object.values(agents)) a.destroy();
  step('report', 'done');
  return report;
}

function detectHostingFromPages(pages) {
  for (const p of pages) {
    const h = C.detectHosting(p.headers);
    if (h) return h;
  }
  return null;
}

function ruleSummary(r) {
  const parts = [];
  const real = r.findings.filter((f) => f.severity !== 'info');
  const serious = r.counts.critical + r.counts.high;
  if (!real.length) parts.push(`Grade ${r.grade} (${r.score}/100). Nothing to fix among the checks we ran.`);
  else {
    parts.push(
      `Grade ${r.grade} (${r.score}/100). ${real.length} thing${real.length === 1 ? '' : 's'} to fix${
        serious ? `, ${[r.counts.critical && `${r.counts.critical} critical`, r.counts.high && `${r.counts.high} high`].filter(Boolean).join(' and ')}` : real.length === 1 ? ', and it is not urgent' : ', none of them urgent'
      }.`,
    );
    parts.push(`The first fix: ${real[0].title}.`);
    const headerFixes = real.filter((f) => f.fixKey && ['hsts', 'framing', 'nosniff'].includes(f.fixKey));
    if (headerFixes.length >= 2) parts.push(`${headerFixes.length} of the fixes are headers that go in the same place, so they take a few minutes together.`);
  }
  const good = [];
  if (r.tls && r.tls.postQuantum && r.tls.postQuantum.hybridKeyExchange) good.push('connections already use post-quantum key exchange');
  else if (r.tls && r.tls.protocols && r.tls.protocols.tls13) good.push('HTTPS with TLS 1.3');
  if (r.checks.find((c) => c.id === 'service-keys' && c.status === 'pass') && r.checks.find((c) => c.id === 'secrets' && c.status === 'pass')) good.push('no keys found in the code visitors receive');
  if (r.checks.find((c) => c.id === 'libraries' && c.status === 'pass') && r.libraries.length) good.push('no known vulnerabilities in the libraries we could identify');
  if (good.length) parts.push(`Already good: ${good.join(', ')}.`);
  return parts.join(' ');
}

// Optional plain-language summary written by Claude. It receives only titles and counts, never page
// content or anything found in the code, and it never changes the grade.
async function aiSummary(r, ai) {
  const lines = r.findings.map((f) => `- [${f.severity}] ${f.title}${f.scope ? ` (${f.scope})` : ''}`).join('\n');
  const prompt = `You write the opening summary of a website security report for a non-specialist site owner.
Site: ${r.host}. Grade ${r.grade}, score ${r.score}/100. Hosting: ${r.platform.hosting || 'unknown'}. Built with: ${r.platform.apps.join(', ') || 'unknown'}.
Findings, most serious first:
${lines || '- none'}

Write 2 or 3 short sentences in plain English: how the site is doing overall, the one fix to do first and why it matters, and whether the rest is quick. No headings, no lists, no exclamation marks, do not repeat the score.`;
  const res = await (ai.fetchJson || getJson)(ai.endpoint || 'https://api.anthropic.com/v1/messages', {
    headers: { 'x-api-key': ai.apiKey, 'anthropic-version': '2023-06-01' },
    body: { model: ai.model, max_tokens: 220, messages: [{ role: 'user', content: prompt }] },
    timeoutMs: 20000,
  });
  const text = res && Array.isArray(res.content) ? res.content.filter((c) => c.type === 'text').map((c) => c.text).join(' ').trim() : '';
  return text && text.length < 1200 ? text : null;
}

module.exports = { scanSite, normalizeTarget, parseRobots, ScanError, STEPS, SECTIONS, ruleSummary };
