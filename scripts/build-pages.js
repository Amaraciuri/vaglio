#!/usr/bin/env node
'use strict';
// Builds the static explanation page for GitHub Pages into docs/. The check list, the sieve, the
// post-quantum figures and the version all come from the code and data in this repository, so the
// page cannot drift from what the tool really does. Run: npm run pages
const fs = require('node:fs');
const path = require('node:path');
const { CHECKS } = require('../src/web/checks');
const { SECTIONS } = require('../src/web/site');
const pkg = require('../package.json');

const root = path.join(__dirname, '..');
const out = path.join(root, 'docs');
const board = JSON.parse(fs.readFileSync(path.join(root, 'boards', 'finance.json'), 'utf8'));
const demo = JSON.parse(fs.readFileSync(path.join(root, 'boards', 'demo-scan.json'), 'utf8'));
// A local test site from vaglio's own test suite, built with typical attacks (test/helpers/site-fixture.js).
const infected = JSON.parse(fs.readFileSync(path.join(root, 'boards', 'demo-infected.json'), 'utf8'));
const REPO = 'https://github.com/Amaraciuri/vaglio';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// ---------- the sieve, drawn the same way as in the web app ----------
const CENTER = 'https';
const ORDER = [
  'redirect', 'cert', 'cert-expiry', 'tls13', 'legacy-tls', 'pq', 'hsts', 'csp',
  'framing', 'nosniff', 'referrer', 'permissions', 'banner', 'cookies', 'cookies-httponly', 'mixed', 'forms', 'sri',
  'service-keys', 'secrets', 'libraries', 'blocklists', 'lookalike', 'injected', 'redirects', 'drainer', 'wallet', 'uploads',
  'spf', 'dmarc', 'dnssec', 'caa', 'subdomains', 'registrar', 'exposed-files', 'open-database',
];
const RINGS = [{ r: 42, n: 8, hr: 10 }, { r: 72, n: 12, hr: 8.5 }, { r: 99, n: 16, hr: 7 }];
const label = Object.fromEntries(CHECKS);
const status = Object.fromEntries(demo.checks.map((c) => [c.id, c.status]));
const statusTest = Object.fromEntries(infected.checks.map((c) => [c.id, c.status]));
const ids = [...ORDER.filter((id) => label[id]), ...CHECKS.map(([id]) => id).filter((id) => id !== CENTER && !ORDER.includes(id))];
const holes = [[CENTER, 120, 120, 12]];
let at = 0;
RINGS.forEach((ring, ri) => {
  ids.slice(at, at + ring.n).forEach((id, k) => {
    const a = (k / ring.n) * Math.PI * 2 - Math.PI / 2 + (ri % 2 ? Math.PI / ring.n : 0);
    holes.push([id, 120 + ring.r * Math.cos(a), 120 + ring.r * Math.sin(a), ring.hr]);
  });
  at += ring.n;
});
const STATE = { pass: 'Passed.', skip: 'Not checked on this scan.', note: 'Worth knowing, nothing to fix.', low: 'Low: fix when convenient.', medium: 'Medium: worth fixing soon.', high: 'High: fix this week.', critical: 'Critical: fix today.' };
const sieveSvg = `<svg class="sieve" viewBox="0 0 240 240" role="img" aria-label="A sieve with ${holes.length} holes, one per check. On this example scan, ${demo.checks.filter((c) => c.status === 'pass').length} passed.">
  <circle cx="120" cy="120" r="112" class="mesh"/><circle cx="120" cy="120" r="115" class="rim"/>
  ${holes.map(([id, x, y, r], i) => `<circle class="hole ${status[id] || 'skip'}" data-i="${i}" data-label="${esc(label[id])}" data-real="${status[id] || 'skip'}" data-test="${statusTest[id] || 'skip'}" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r}"/>`).join('\n  ')}
</svg>`;
const EXAMPLES = {
  real: `A real scan of ${demo.host}: grade ${demo.grade}, ${demo.score} out of 100. Only two small things stay in the sieve.`,
  test: `A test site from vaglio’s own test suite, built with typical attacks: grade ${infected.grade}. A wallet drainer, a recovery-phrase form, code from a phishing-listed domain and a hidden redirect all stay in the sieve.`,
};

// ---------- what each area checks ----------
const AREAS = [
  ['Connection', 'HTTPS, the certificate, retired TLS versions and post-quantum key exchange.'],
  ['Headers', 'The protections a server can switch on in the browser, judged on what they actually allow.'],
  ['Cookies', 'Session cookies that page scripts and the network cannot read.'],
  ['Page content', 'Mixed content, forms sent in clear, and scripts from public CDNs without a fixed version.'],
  ['Code', 'Keys and secrets in the JavaScript visitors download, and libraries with published vulnerabilities.'],
  ['Malware and phishing', 'Signs that the site was hacked or is being used against the people who visit it.'],
  ['Wallet safety', 'For sites that connect crypto wallets: where the wallet code comes from, and drainer behaviour.'],
  ['Domain and email', 'The records that stop email spoofing, subdomain takeover and domain hijacking.'],
  ['Owner checks', 'Only for the site’s owner, after proving the domain is theirs.'],
];
const DETAIL = {
  blocklists: 'MetaMask, ScamSniffer, Polkadot and OpenPhish lists, for the site and everything it loads',
  injected: 'EtherHiding, fake “verify you are human” pages, address swappers, skimmers, miners, hidden frames and spam links',
  drainer: 'approval and signature requests combined with drainer habits, reports to Telegram bots, recovery-phrase forms',
  wallet: 'versions published by attackers, wallet code from a CDN without a fixed version, no script policy on a dapp',
  pq: 'the hybrid X25519MLKEM768 group that current browsers offer',
  registrar: 'transfer lock, expiry, and a wallet site on a days-old domain',
  'exposed-files': '.env, .git, database dumps, backups, private keys',
  'open-database': 'Supabase and Firebase, asked only for a row count',
  uploads: 'harmless test files reveal whether a form lets a script run',
  libraries: 'looked up in the OSV vulnerability database',
  lookalike: 'look-alike letters, one letter off, or a brand name plus words like “airdrop”',
};
const areaHtml = AREAS.map(([name, intro]) => {
  const list = CHECKS.filter(([id]) => SECTIONS[id] === name);
  if (!list.length) return '';
  return `<div class="area">
      <h3>${esc(name)}</h3>
      <p class="area-intro">${esc(intro)}</p>
      <ul>${list.map(([id, l]) => `<li><span class="mark" aria-hidden="true"></span><span><strong>${esc(l)}</strong>${DETAIL[id] ? `<span class="check-detail">${esc(DETAIL[id])}</span>` : ''}</span></li>`).join('')}</ul>
    </div>`;
}).join('\n    ');

// ---------- post-quantum board ----------
const live = board.entries.filter((e) => e.reachable);
const pqCount = live.filter((e) => e.pq).length;
const cats = [...new Set(board.entries.map((e) => e.category))];
const measured = new Date(board.measuredAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const boardRows = cats.map((c) => {
  const l = live.filter((e) => e.category === c);
  const not = l.filter((e) => !e.pq).map((e) => e.name);
  return `<tr><th scope="row">${esc(c)}</th><td class="num">${l.filter((e) => e.pq).length} of ${l.length}</td><td>${not.length ? esc(not.join(', ')) : '<span class="muted">all of them offer it</span>'}</td></tr>`;
}).join('');
const legacy = live.filter((e) => e.legacy).map((e) => e.name);

const copy = (text) => `<button type="button" class="copy" data-copy="${esc(text)}">Copy</button>`;
const cmd = (lines) => {
  const text = lines.join('\n');
  return `<div class="cmd"><pre><code>${lines.map((l) => esc(l)).join('\n')}</code></pre>${copy(text)}</div>`;
};

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vaglio: a free security sieve for websites, code and wallets</title>
<meta name="description" content="vaglio is a free, open-source security check for websites, code, browser extensions and crypto wallet connections. It runs on your own computer and tells you what to fix first.">
<meta property="og:title" content="vaglio: what falls through is what to fix">
<meta property="og:description" content="A free, open-source security check for websites, code, browser extensions and wallet connections. ${CHECKS.length} checks, runs on your own computer.">
<meta name="theme-color" content="#f2f4f1">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<style>
@font-face { font-family: "Atkinson Next"; src: url("fonts/atkinson-hyperlegible-next-latin-400-normal.woff2") format("woff2"); font-weight: 400; font-display: swap; }
@font-face { font-family: "Atkinson Next"; src: url("fonts/atkinson-hyperlegible-next-latin-700-normal.woff2") format("woff2"); font-weight: 700; font-display: swap; }
@font-face { font-family: "Atkinson Next"; src: url("fonts/atkinson-hyperlegible-next-latin-800-normal.woff2") format("woff2"); font-weight: 800; font-display: swap; }
@font-face { font-family: "JetBrains Mono"; src: url("fonts/jetbrains-mono-latin-400-normal.woff2") format("woff2"); font-weight: 400; font-display: swap; }
:root {
  --paper: #f2f4f1; --paper-deep: #e6ebe7; --ink: #14262b; --ink-soft: #46595e; --rule: #c7d1cc;
  --critical: #9b1c1c; --high: #b9400d; --medium: #9a6400; --low: #34698f; --note: #9aa9ab; --pass: #2e6b4a; --focus: #1d6fd6;
  --sans: "Atkinson Next", "Atkinson Hyperlegible", system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; scroll-behavior: smooth; }
body { margin: 0; background: var(--paper); color: var(--ink); font-family: var(--sans); font-size: 1.125rem; line-height: 1.6; }
a { color: inherit; text-underline-offset: 0.18em; text-decoration-thickness: 1px; }
a:hover { text-decoration-thickness: 2px; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; border-radius: 2px; }
h1, h2, h3 { margin: 0; line-height: 1.15; }
p { margin: 0; }
.wrap { width: min(100% - 2.5rem, 64rem); margin-inline: auto; }

.top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.6rem 1rem; padding: 1.4rem 0; }
.brand { display: inline-flex; align-items: center; gap: 0.55rem; font-weight: 800; font-size: 1.35rem; letter-spacing: -0.02em; text-decoration: none; }
.brand img { width: 1.75rem; height: 1.75rem; }
.top nav { display: flex; flex-wrap: wrap; gap: 0.4rem 1.4rem; font-size: 1rem; color: var(--ink-soft); }
.top nav a { white-space: nowrap; }

.hero { display: grid; grid-template-columns: minmax(0, 1fr); gap: 3rem; align-items: center; padding: 2rem 0 4rem; }
.hero > * { min-width: 0; }
.hero-sieve { margin: 0; }
@media (min-width: 52rem) {
  .hero { grid-template-columns: minmax(0, 23rem) minmax(0, 1fr); gap: 4rem; padding-top: 3.5rem; }
  .hero-sieve { order: -1; }
}
.sieve-box { max-width: 23rem; width: 100%; margin-inline: auto; }
.examples { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.7rem; }
.examples button { font: inherit; font-size: 0.95rem; font-weight: 700; color: var(--ink); background: transparent; border: 2px solid var(--ink); border-radius: 999px; padding: 0.35rem 0.95rem; cursor: pointer; }
.examples button[aria-pressed="true"] { background: var(--ink); color: var(--paper); }
.sieve-hint { margin-top: 1rem; font-size: 0.9rem; color: var(--ink-soft); }
.hero-sieve .legend { margin-top: 1rem; font-size: 0.85rem; gap: 0.35rem 1rem; }
.sieve { width: 100%; height: auto; display: block; touch-action: manipulation; }
.sieve .rim { fill: none; stroke: var(--ink); stroke-width: 7; }
.sieve .mesh { fill: var(--paper-deep); }
.hole { stroke-width: 2; transition: fill 0.4s ease, stroke 0.4s ease, r 0.2s ease; cursor: pointer; }
.hole.pass { fill: var(--paper); stroke: var(--ink-soft); }
.hole.skip { fill: transparent; stroke: var(--note); stroke-dasharray: 3 3; }
.hole.note { fill: var(--note); stroke: var(--note); }
.hole.low { fill: var(--low); stroke: var(--low); }
.hole.medium { fill: var(--medium); stroke: var(--medium); }
.hole.high { fill: var(--high); stroke: var(--high); }
.hole.critical { fill: var(--critical); stroke: var(--critical); }
.hole.idle { fill: var(--paper); stroke: var(--rule); }
.hole.on { stroke: var(--ink); stroke-width: 3.5; }
.sieve-caption { margin-top: 1rem; font-size: 0.98rem; color: var(--ink); min-height: 4.8em; max-width: 30rem; }
.sieve-caption strong { color: var(--ink); }

.hero h1 { font-size: clamp(2.4rem, 6vw, 4rem); font-weight: 800; letter-spacing: -0.03em; max-width: 13ch; }
.lede { margin-top: 1.4rem; font-size: 1.22rem; max-width: 36rem; }
.name-note { margin-top: 0.9rem; color: var(--ink-soft); max-width: 36rem; }
.hero .cmd { margin-top: 2rem; max-width: 36rem; }
.split > *, .tools > *, .areas > * { min-width: 0; }

.cmd { position: relative; background: var(--ink); color: var(--paper); border-radius: 6px; }
.cmd pre { margin: 0; padding: 1rem 5.5rem 1rem 1.1rem; overflow-x: auto; font-family: var(--mono); font-size: 0.92rem; line-height: 1.7; }
.copy { position: absolute; top: 0.6rem; right: 0.6rem; font: inherit; font-size: 0.85rem; font-weight: 700; color: var(--ink); background: var(--paper); border: 0; border-radius: 4px; padding: 0.3rem 0.7rem; cursor: pointer; }
.copy:hover { background: #fff; }
@media (max-width: 40rem) { .cmd pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.86rem; } }

section { padding: 3.5rem 0; border-top: 1px solid var(--rule); }
section > h2 { font-size: clamp(1.6rem, 3vw, 2.1rem); font-weight: 800; letter-spacing: -0.015em; max-width: 24ch; }
.intro { margin-top: 0.9rem; max-width: 40rem; color: var(--ink-soft); }

.legend { display: flex; flex-wrap: wrap; gap: 0.5rem 1.4rem; margin-top: 1.6rem; font-size: 0.95rem; color: var(--ink-soft); }
.legend span { display: inline-flex; align-items: center; gap: 0.45rem; }
.dot { width: 0.75rem; height: 0.75rem; border-radius: 50%; flex: none; border: 2px solid; }
.mark { width: 0.8rem; height: 0.8rem; border-radius: 50%; flex: none; border: 2px solid var(--ink-soft); background: var(--paper); margin-top: 0.42rem; }
.dot.pass { background: var(--paper); border-color: var(--ink-soft); }
.dot.skip { background: transparent; border-color: var(--note); border-style: dashed; }
.dot.note { background: var(--note); border-color: var(--note); }
.dot.low { background: var(--low); border-color: var(--low); }
.dot.medium { background: var(--medium); border-color: var(--medium); }
.dot.high { background: var(--high); border-color: var(--high); }
.dot.critical { background: var(--critical); border-color: var(--critical); }

.areas { display: grid; gap: 2.4rem 3.5rem; margin-top: 2.6rem; }
@media (min-width: 52rem) { .areas { grid-template-columns: 1fr 1fr; } }
.area h3 { font-size: 1.2rem; }
.area-intro { margin-top: 0.35rem; color: var(--ink-soft); font-size: 1rem; }
.area ul { list-style: none; padding: 0; margin: 0.9rem 0 0; display: grid; gap: 0.55rem; }
.area li { display: flex; gap: 0.7rem; font-size: 1.02rem; }
.area li strong { font-weight: 700; }
.check-detail { display: block; color: var(--ink-soft); font-size: 0.92rem; line-height: 1.45; }

.more { margin-top: 3rem; }
.more h3 { font-size: 1.2rem; }
.tools { display: grid; gap: 1rem; margin-top: 1rem; }
@media (min-width: 52rem) { .tools { grid-template-columns: 1fr 1fr; } }
.tool { border-left: 3px solid var(--ink); padding: 0.1rem 0 0.1rem 1rem; }
.tool code { font-family: var(--mono); font-size: 0.92rem; }
.tool p { color: var(--ink-soft); font-size: 1rem; margin-top: 0.2rem; }

.steps { list-style: none; counter-reset: step; padding: 0; margin: 2.2rem 0 0; display: grid; gap: 2.2rem; max-width: 44rem; }
.steps > li { counter-increment: step; display: grid; grid-template-columns: 2.6rem minmax(0, 1fr); gap: 0 1rem; }
.steps > li::before { content: counter(step); font-weight: 800; font-size: 1.1rem; line-height: 1; color: var(--ink); width: 2.4rem; height: 2.4rem; border: 2px solid var(--ink); border-radius: 50%; display: grid; place-items: center; }
.steps h3 { font-size: 1.2rem; padding-top: 0.35rem; }
.steps p { margin: 0.4rem 0 0.9rem; color: var(--ink-soft); }
.steps .cmd, .steps p { grid-column: 2; }

.alerts { margin: 1.4rem 0 0; padding-left: 1.2rem; max-width: 40rem; display: grid; gap: 0.35rem; }
.split { display: grid; gap: 2rem; margin-top: 2rem; }
@media (min-width: 52rem) { .split { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); align-items: start; } }

.figures { display: flex; flex-wrap: wrap; gap: 1.4rem 3.5rem; margin-top: 2rem; }
.figures div { display: grid; }
.figures strong { font-size: clamp(2.4rem, 5vw, 3.2rem); font-weight: 800; letter-spacing: -0.03em; line-height: 1; }
.figures span { color: var(--ink-soft); max-width: 16ch; margin-top: 0.3rem; }
.table-wrap { overflow-x: auto; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; font-size: 1rem; }
@media (min-width: 40rem) { table { min-width: 34rem; } }
th, td { text-align: left; padding: 0.7rem 1rem 0.7rem 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
thead th { font-size: 0.9rem; color: var(--ink-soft); font-weight: 700; }
td.num { white-space: nowrap; font-weight: 700; }
.muted { color: var(--ink-soft); }
.fine { margin-top: 1.2rem; font-size: 0.95rem; color: var(--ink-soft); max-width: 44rem; }

.leaves { display: grid; gap: 1.1rem; margin-top: 2rem; max-width: 46rem; }
.leaves div { display: grid; gap: 0.15rem; }
@media (min-width: 40rem) { .leaves div { grid-template-columns: 10rem minmax(0, 1fr); gap: 1rem; } }
.leaves dt, .leaves code { font-family: var(--mono); font-size: 0.95rem; }
.leaves dd { margin: 0; color: var(--ink-soft); }

.foot { border-top: 1px solid var(--rule); padding: 2rem 0 3rem; display: flex; flex-wrap: wrap; gap: 0.6rem 2rem; font-size: 0.95rem; color: var(--ink-soft); }
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } .hole { transition: none; } }
</style>
</head>
<body>
<header class="wrap top">
  <a class="brand" href="./"><img src="favicon.svg" alt="">vaglio</a>
  <nav aria-label="Page"><a href="#run">Run it</a><a href="#watch">Watch your sites</a><a href="${REPO}">Source code</a></nav>
</header>

<main>
<div class="wrap hero">
  <div class="hero-text">
    <h1>What falls through is what to fix.</h1>
    <p class="lede">vaglio is a free, open-source security check for websites, code, browser extensions and crypto wallet connections. It runs on your own computer, reads what any visitor would receive, and tells you in plain words what to fix first.</p>
    <p class="name-note">Vaglio is Italian for sieve: ${CHECKS.length} holes, one for each check, and only the problems stay behind.</p>
    ${cmd(['git clone ' + REPO, 'cd vaglio', 'node bin/vaglio.js site yoursite.com'])}
  </div>
  <figure class="hero-sieve">
    <div class="sieve-box">${sieveSvg}</div>
    <p class="sieve-hint">Point at a hole to see which check it is.</p>
    <div class="examples" role="group" aria-label="Example scans">
      <button type="button" data-example="real" aria-pressed="true">A real site</button>
      <button type="button" data-example="test" aria-pressed="false">A hacked test site</button>
    </div>
    <figcaption class="sieve-caption" id="caption" aria-live="polite">${esc(EXAMPLES.real)}</figcaption>
    <div class="legend" aria-label="What the colours mean">
      <span><span class="dot pass"></span>passed</span><span><span class="dot note"></span>note</span><span><span class="dot low"></span>low</span><span><span class="dot medium"></span>medium</span><span><span class="dot high"></span>high</span><span><span class="dot critical"></span>critical</span><span><span class="dot skip"></span>not checked</span>
    </div>
  </figure>
</div>

<section class="wrap" id="checks" aria-labelledby="checks-title">
  <h2 id="checks-title">What it checks on a website</h2>
  <p class="intro">Up to 20 pages, the scripts they load and the public records of the domain. Each problem is listed once, however many pages share it, with why it matters and how to fix it on the platform the site runs on.</p>
  <div class="areas">
    ${areaHtml}
  </div>
  <div class="more">
    <h3>Beyond websites</h3>
    <div class="tools">
      <div class="tool"><code>vaglio scan &lt;folder&gt;</code><p>Your code, an unpacked extension, or an archive (.zip .crx .apk .ipa .xpi): seed phrases and private keys left in code, wallet secrets sent over the network, package versions published by attackers in your lockfile, and which cryptography still needs a post-quantum plan. Nothing leaves your computer.</p></div>
      <div class="tool"><code>vaglio extensions</code><p>Every browser extension installed on this computer: what it can access, and whether it sends wallet secrets anywhere.</p></div>
      <div class="tool"><code>vaglio domain &lt;host&gt;</code><p>One server from the outside: TLS versions, the certificate, and post-quantum key exchange.</p></div>
      <div class="tool"><code>vaglio board</code><p>Post-quantum readiness of banks, exchanges, wallets and payment companies, measured from where you are.</p></div>
    </div>
  </div>
</section>

<section class="wrap" id="run" aria-labelledby="run-title">
  <h2 id="run-title">Run it in two minutes</h2>
  <p class="intro">You need Node.js 20 or newer. There is nothing else to install: vaglio has no dependencies.</p>
  <ol class="steps">
    <li><h3>Download it</h3><p>Once. Updating later is git pull.</p>${cmd(['git clone ' + REPO, 'cd vaglio'])}</li>
    <li><h3>Check a website</h3><p>Any address. It takes 20 to 60 seconds and prints the grade, the fixes in order of importance, and what is already good.</p>${cmd(['node bin/vaglio.js site yoursite.com'])}</li>
    <li><h3>Or use the web page</h3><p>The same check with a report you can share: open http://localhost:8080 after this.</p>${cmd(['npm start'])}</li>
  </ol>
  <p class="fine">Add --json for machine-readable output, or --fail-on high to make a CI job fail when something serious turns up. Code scans can also write SARIF for GitHub code scanning.</p>
</section>

<section class="wrap" id="watch" aria-labelledby="watch-title">
  <h2 id="watch-title">Watch your own sites every day, for free</h2>
  <p class="intro">Most attacks on websites and dapps are found the same way: a script nobody added shows up one morning. vaglio watch scans a site, compares it with the last scan and alerts you when something changes. GitHub Actions runs it for free on a schedule.</p>
  <div class="split">
    <div>
      <h3>You get an alert when</h3>
      <ul class="alerts">
        <li>a script from a new domain appears on your pages</li>
        <li>the wallet connector, or its version, changes</li>
        <li>a new high or critical problem turns up</li>
        <li>the site, or something it loads, lands on a phishing or malware list</li>
        <li>the grade drops</li>
      </ul>
    </div>
    <div>
      <h3>Set it up</h3>
      <p class="intro">Copy <a href="${REPO}/blob/main/.github/workflows/watch.example.yml">watch.example.yml</a> into .github/workflows/ of any repository, put your address in SITE, and add a VAGLIO_TELEGRAM secret (bot token:chat id) or a VAGLIO_WEBHOOK. Or run it from your own cron:</p>
      <div style="margin-top:1rem">${cmd(['node bin/vaglio.js watch yoursite.com --telegram <token:chat>'])}</div>
    </div>
  </div>
</section>

<section class="wrap" id="owner" aria-labelledby="owner-title">
  <h2 id="owner-title">Deeper checks, only on your own sites</h2>
  <p class="intro">For everyone else, vaglio is passive: nothing is submitted, guessed or attacked. On a site you own, three more checks look for what an attacker would try.</p>
  <div class="tools" style="margin-top:2rem">
    <div class="tool"><code>--deep</code><p>Files that should never be public (.env, the .git folder, database dumps, backups, private keys) and database tables anyone can read with the key in your site code. Tables are asked only for their row count: no data is copied.</p></div>
    <div class="tool"><code>--deep --upload</code><p>For forms that accept files: harmless, clearly named test files show whether the server would run an uploaded script, serve an uploaded page from your domain, or list the upload folder.</p></div>
  </div>
  <p class="fine">On the web page, owners prove the domain is theirs with one DNS record that the page gives them. Use these checks only on sites you own or are allowed to test.</p>
</section>

<section class="wrap" id="board" aria-labelledby="board-title">
  <h2 id="board-title">Who already protects connections against quantum computers?</h2>
  <p class="intro">Traffic recorded today can be decrypted later, once quantum computers break today’s key exchange. Browsers already offer a hybrid post-quantum key exchange; the question is whether the site accepts it. Measured on ${esc(measured)} from ${esc(board.measuredFrom || 'one location')}, the way any browser connects.</p>
  <div class="figures">
    <div><strong>${pqCount} of ${live.length}</strong><span>finance and crypto sites offer it</span></div>
    ${cats.map((c) => {
      const l = live.filter((e) => e.category === c);
      return `<div><strong>${l.filter((e) => e.pq).length}/${l.length}</strong><span>${esc(c)}</span></div>`;
    }).join('')}
  </div>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Group</th><th scope="col">Post-quantum</th><th scope="col">Not yet</th></tr></thead>
      <tbody>${boardRows}</tbody>
    </table>
  </div>
  <p class="fine">“Not yet” does not mean a site is unsafe today. ${legacy.length ? `${esc(legacy.join(' and '))} also still accept${legacy.length === 1 ? 's' : ''} retired TLS 1.1. ` : ''}Large sites use CDNs, so results can differ between regions. Repeat it yourself with vaglio board.</p>
</section>

<section class="wrap" id="privacy" aria-labelledby="privacy-title">
  <h2 id="privacy-title">What leaves your computer</h2>
  <dl class="leaves">
    <div><dt>scan, extensions</dt><dd>Nothing. They read files and make no network connections.</dd></div>
    <div><dt>domain</dt><dd>A few TLS handshakes to the server you name.</dd></div>
    <div><dt>site, watch</dt><dd>The requests a visitor’s browser would make to that site, plus DNS lookups, certificate logs (crt.sh), library versions (osv.dev), domain registration (rdap.org), and the public phishing lists, downloaded once a day. Only domain names are compared with those lists; nothing about the site is sent to their publishers.</dd></div>
    <div><dt>optional</dt><dd>URLhaus and Google Safe Browsing receive host names, so they run only with a key you set. Claude writes a summary paragraph only if you give it an API key, and receives finding titles only.</dd></div>
  </dl>
  <p class="fine">vaglio is a first screening based on fixed rules, not an audit. It points to places a person should look at: a clean result does not prove a site is safe, and a finding does not prove it is not.</p>
</section>
</main>

<footer class="wrap foot">
  <span>vaglio ${esc(pkg.version)}</span>
  <span>Free and open source, MIT licence</span>
  <a href="${REPO}">Source code and README</a>
  <a href="${REPO}/issues">Report a problem</a>
</footer>

<script>
(() => {
  const EXAMPLES = ${JSON.stringify(EXAMPLES)};
  const STATE = ${JSON.stringify(STATE)};
  const caption = document.getElementById('caption');
  const holes = [...document.querySelectorAll('.hole')];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let example = 'real';
  let current = null;
  const stateOf = (h) => h.dataset[example];
  const describe = () => { caption.textContent = EXAMPLES[example]; };
  const show = (h) => {
    if (current) current.classList.remove('on');
    current = h;
    if (!h) return describe();
    h.classList.add('on');
    caption.textContent = '';
    const b = document.createElement('strong');
    b.textContent = h.dataset.label;
    caption.append(b, document.createTextNode('. ' + STATE[stateOf(h)]));
  };
  const paint = (animate) => {
    holes.forEach((h, i) => {
      const cls = 'hole ' + stateOf(h) + (h === current ? ' on' : '');
      if (animate && !reduce) {
        h.setAttribute('class', 'hole idle');
        setTimeout(() => h.setAttribute('class', cls), 120 + i * 30);
      } else h.setAttribute('class', cls);
    });
  };
  for (const h of holes) {
    h.addEventListener('pointerenter', () => show(h));
    h.addEventListener('click', () => show(current === h ? null : h));
  }
  document.querySelector('.sieve').addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') show(null); });
  for (const b of document.querySelectorAll('[data-example]')) {
    b.addEventListener('click', () => {
      example = b.dataset.example;
      for (const x of document.querySelectorAll('[data-example]')) x.setAttribute('aria-pressed', String(x === b));
      if (current) { current.classList.remove('on'); current = null; }
      describe();
      paint(true);
    });
  }
  // One reveal when the page opens: the holes take their result from the middle outwards.
  if (!reduce) requestAnimationFrame(() => paint(true));

  for (const b of document.querySelectorAll('.copy')) {
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = 'Copied'; }
      catch { b.textContent = 'Select and copy'; }
      setTimeout(() => (b.textContent = 'Copy'), 1800);
    });
  }
})();
</script>
</body>
</html>
`;

const notFound = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Page not found · vaglio</title><link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>
@font-face { font-family: "Atkinson Next"; src: url("/fonts/atkinson-hyperlegible-next-latin-800-normal.woff2") format("woff2"); font-weight: 800; }
@font-face { font-family: "Atkinson Next"; src: url("/fonts/atkinson-hyperlegible-next-latin-400-normal.woff2") format("woff2"); font-weight: 400; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f2f4f1; color: #14262b; font-family: "Atkinson Next", system-ui, sans-serif; font-size: 1.125rem; }
main { width: min(100% - 2.5rem, 34rem); }
h1 { font-weight: 800; font-size: 2.2rem; letter-spacing: -0.02em; margin: 1.2rem 0 0.6rem; }
p { margin: 0 0 1.2rem; color: #46595e; }
a { color: inherit; font-weight: 700; }
</style></head>
<body><main><img src="/favicon.svg" alt="" width="48" height="48">
<h1>This page fell through the sieve.</h1>
<p>There is nothing at this address.</p>
<a href="/">Go to the vaglio home page</a></main></body></html>
`;
// Cloudflare serves docs/ as a static site with no Worker code: free, and deployed from Git with path /docs.
const wrangler = `// Cloudflare: serves this folder as a static site (no Worker code, so it costs nothing).
// Deploy with the dashboard's Git integration (path /docs) or: npx wrangler deploy
{
  "name": "vaglio",
  "compatibility_date": "2026-11-29",
  "assets": {
    "directory": ".",
    "not_found_handling": "404-page"
  }
}
`;

fs.mkdirSync(path.join(out, 'fonts'), { recursive: true });
fs.writeFileSync(path.join(out, 'index.html'), html);
fs.writeFileSync(path.join(out, '404.html'), notFound);
fs.writeFileSync(path.join(out, 'wrangler.jsonc'), wrangler);
fs.writeFileSync(path.join(out, '.assetsignore'), 'wrangler.jsonc\n.assetsignore\n.nojekyll\n');
fs.writeFileSync(path.join(out, '.nojekyll'), '');
fs.copyFileSync(path.join(root, 'public', 'favicon.svg'), path.join(out, 'favicon.svg'));
for (const f of fs.readdirSync(path.join(root, 'public', 'fonts'))) fs.copyFileSync(path.join(root, 'public', 'fonts', f), path.join(out, 'fonts', f));
process.stdout.write(`docs/index.html written: ${CHECKS.length} checks, ${holes.length} holes, board ${pqCount}/${live.length}\n`);
