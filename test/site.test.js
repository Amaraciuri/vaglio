'use strict';
// Website scanner and web service, tested against local servers. No request leaves this machine:
// DNS, certificate logs and the vulnerability database are replaced by fixed answers.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync } = require('node:child_process');

const { scanSite, normalizeTarget, parseRobots, ScanError } = require('../src/web/site');
const { request, makeLookup, isBlockedAddress, checkUrl } = require('../src/web/net');
const { readPage } = require('../src/web/html');
const C = require('../src/web/checks');
const { startServer } = require('../src/web/server');
const { probeFiles, verificationToken } = require('../src/web/deep');
const F = require('./helpers/site-fixture');
const { localSupport } = require('../src/tls');
// Node.js builds without OpenSSL 3.5 cannot test the post-quantum handshake; the scan then skips that check.
const PQ = localSupport('X25519MLKEM768');

const LOCAL = { allowPrivate: true, anyPort: true };
let hasOpenssl = true;
try {
  execFileSync('openssl', ['version'], { stdio: 'ignore' });
} catch {
  hasOpenssl = false;
}

const { fromLists } = require('../src/web/intel');
// A small, fixed set of lists so the scan never reaches the real services during tests.
const testIntel = (extra = {}) => fromLists([
  { id: 'test', name: 'Test list', deny: ['evil-phish.example', 'bad-cdn-domain.example', ...(extra.deny || [])], allow: [] },
]);

const scanFixture = (site, extra = {}) =>
  scanSite(`localhost:${site.port}`, {
    policy: LOCAL, ca: site.cert, httpPort: site.httpPort, resolver: F.mockResolver(), fetchJson: F.mockFetchJson(),
    intel: testIntel(), skipRegistrar: true, ...extra,
  });

test('private and reserved addresses are refused', async () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.9', '0.0.0.0', '::1', '::', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::a9fe:a9fe', '2002:7f00:1::1']) {
    assert.equal(isBlockedAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '217.65.159.134', '2606:4700::1111', '2a00:1450:4001::1']) assert.equal(isBlockedAddress(ip), false, ip);
  for (const u of ['http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://[::1]/', 'http://169.254.169.254/latest/meta-data/', 'http://localhost/', 'http://db.internal/', 'ftp://example.org/', 'http://user:pw@example.org/', 'https://example.org:8443/']) {
    assert.throws(() => checkUrl(u), { code: 'EBLOCKED' }, u);
  }
  assert.doesNotThrow(() => checkUrl('https://example.org/path?q=1'));
  // A public-looking name that resolves to a private address is refused when the socket connects.
  const lookup = makeLookup({});
  await assert.rejects(new Promise((res, rej) => lookup('localhost', {}, (e, a) => (e ? rej(e) : res(a)))), { code: 'EBLOCKED' });
  await assert.rejects(request('http://127.0.0.1:9/', { policy: { anyPort: true } }), { code: 'EBLOCKED' });
  assert.throws(() => checkUrl('http://localhost./'), { code: 'EBLOCKED' });
});

test('every redirect hop is checked again', async (t) => {
  // Only the name "localhost" is exempted, so the test server is reachable but each redirect target is judged on its own.
  let next = '';
  const srv = http.createServer((req, res) => {
    res.writeHead(302, { location: next });
    res.end();
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  const { fetchFollow } = require('../src/web/net');
  const policy = { anyPort: true, allowHosts: ['localhost'] };
  const start = `http://localhost:${srv.address().port}/`;
  for (const target of ['http://169.254.169.254/latest/meta-data/', `http://127.0.0.1:${srv.address().port}/`, 'http://10.0.0.5/', 'file:///etc/passwd', 'http://metadata.internal/']) {
    next = target;
    await assert.rejects(fetchFollow(start, { policy }), { code: 'EBLOCKED' }, target);
  }
  await assert.rejects(scanSite(`http://127.0.0.1:${srv.address().port}/`, { policy: { anyPort: true } }), ScanError);
});

test('addresses typed by people are normalized', () => {
  assert.equal(normalizeTarget('Example.org').url.href, 'https://example.org/');
  assert.equal(normalizeTarget('http://example.org/blog?x=1#top').url.href, 'http://example.org/blog?x=1');
  assert.equal(normalizeTarget('www.example.org').apex, 'example.org');
  for (const bad of ['', '   ', 'not a site', 'javascript:alert(1)', 'file:///etc/passwd', 'localhost', '10.0.0.1']) assert.throws(() => normalizeTarget(bad), ScanError, bad);
});

test('robots.txt rules', () => {
  const r = parseRobots('User-agent: *\nDisallow: /private\nDisallow: /*.pdf$\nAllow: /private/ok\n\nSitemap: https://x.org/s.xml');
  assert.deepEqual(r.sitemaps, ['https://x.org/s.xml']);
  assert.equal(r.allowed('/private/a'), false);
  assert.equal(r.allowed('/private/ok/page'), true);
  assert.equal(r.allowed('/docs/file.pdf'), false);
  assert.equal(r.allowed('/blog'), true);
  assert.equal(parseRobots('User-agent: vaglio\nDisallow: /\n\nUser-agent: *\nDisallow:').allowed('/x'), false);
});

test('page reading: scripts, forms, generator, entities', () => {
  const p = readPage(
    '<html><head><title>A &amp; B</title><meta name="generator" content="WordPress 6.4"><script src="/a.js" integrity="sha384-x"></script><script>var t=1</script><script type="application/ld+json">{}</script></head><body><!-- <script src="/hidden.js"></script> --><a href="/next?x=1&amp;y=2">n</a><a href="javascript:void(0)">j</a><form action="http://x.org/s" method="POST"><input type="password"></form><iframe src="//video.example/e"></iframe></body></html>',
    'https://site.org/dir/page',
  );
  assert.equal(p.title, 'A & B');
  assert.equal(p.generator, 'WordPress 6.4');
  assert.deepEqual(p.scripts.map((s) => s.url || 'inline'), ['https://site.org/a.js', 'inline']);
  assert.equal(p.scripts[0].integrity, 'sha384-x');
  assert.deepEqual(p.links, ['https://site.org/next?x=1&y=2']);
  assert.equal(p.forms.length, 1);
  assert.equal(p.forms[0].action, 'http://x.org/s');
  assert.equal(p.forms[0].method, 'post');
  assert.equal(p.forms[0].password, true);
  assert.deepEqual(p.forms[0].files, []);
  assert.equal(p.forms[0].fields.length, 1);
  assert.equal(p.forms[0].fields[0].type, 'password');
  assert.deepEqual(p.frames.map((f) => f.url), ['https://video.example/e']);
});

test('headers are judged on content, not only presence', () => {
  const judge = (h) => C.headerIssues(h, true).issues.map((i) => i.id).sort();
  const good = {
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=()',
    server: 'nginx',
  };
  assert.deepEqual(judge(good), []);
  assert.deepEqual(judge({ ...good, 'content-security-policy': 'upgrade-insecure-requests' }), ['clickjacking', 'csp-no-scripts']);
  assert.deepEqual(judge({ ...good, 'content-security-policy': "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'" }), ['csp-weak-scripts']);
  assert.deepEqual(judge({ ...good, 'strict-transport-security': 'max-age=300' }), ['hsts-short']);
  assert.deepEqual(judge({ ...good, server: 'Apache/2.4.41 (Ubuntu)' }), ['server-version']);
  assert.ok(C.headerIssues({}, false).issues.every((i) => !i.id.startsWith('hsts')), 'HSTS is not expected on http pages');
});

test('cookies: only real risks are reported', () => {
  const ids = (lines) => C.cookieIssues(lines, true).map((c) => `${c.id}:${c.name}`).sort();
  assert.deepEqual(ids(['PHPSESSID=1; path=/']), ['cookie-no-httponly:PHPSESSID', 'cookie-no-samesite:PHPSESSID', 'cookie-no-secure:PHPSESSID']);
  assert.deepEqual(ids(['PHPSESSID=1; Secure; HttpOnly; SameSite=Lax']), []);
  assert.deepEqual(ids(['session=; Max-Age=0']), []);
  assert.deepEqual(ids(['theme=dark; Secure']), []);
  assert.equal(C.cookieIssues(['theme=dark'], true)[0].severity, 'low');
});

test('libraries are recognised from addresses and banners', () => {
  const v = (u) => C.libsFromUrl(u).map((l) => `${l.name}@${l.version}`);
  assert.deepEqual(v('https://code.jquery.com/jquery-3.4.1.min.js'), ['jquery@3.4.1']);
  assert.deepEqual(v('https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js'), ['bootstrap@4.3.1']);
  assert.deepEqual(v('https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js'), ['moment@2.29.1']);
  assert.deepEqual(v('https://cdnjs.cloudflare.com/ajax/libs/prism/1.23.0/prism.min.js'), ['prismjs@1.23.0']);
  assert.deepEqual(v('https://site.org/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'), ['jquery@3.7.1']);
  assert.deepEqual(v('https://site.org/wp-content/plugins/x/script.js?ver=2.1.0'), []);
  assert.deepEqual(C.libsFromCode('/*! jQuery v3.6.0 | (c) OpenJS Foundation */').map((l) => l.version), ['3.6.0']);
  assert.ok(C.compareVersions('3.10.0', '3.9.9') > 0);
});

test('Supabase keys: service role is critical, anon is a note', () => {
  const { inspectFile } = require('../src/scan');
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const tok = (role) => `${b64({ alg: 'HS256' })}.${b64({ iss: 'supabase', role })}.${'x'.repeat(43)}`;
  const run = (text) => inspectFile({ path: 'a.js', text, binary: false, size: text.length }, (f, add) => C.platformRule(f, add));
  const found = run(`a="${tok('service_role')}";b="${tok('anon')}";c="sb_secret_${'k'.repeat(30)}"`);
  assert.deepEqual(found.map((f) => `${f.id}:${f.severity}`).sort(), ['exposed-service-key:critical', 'exposed-service-key:critical', 'public-supabase-key:info']);
  assert.ok(found.every((f) => !(f.snippet || '').includes('x'.repeat(20))));
});

test('full scan of a local site with typical problems', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({});
  t.after(() => site.close());
  const steps = [];
  const r = await scanFixture(site, { onProgress: (e) => steps.push(`${e.step}:${e.state}`) });
  assert.ok(steps.includes('report:done'));
  assert.equal(r.grade, 'F');
  const ids = new Set(r.findings.map((f) => f.id));
  for (const id of ['exposed-service-key', 'form-insecure', 'dangling-cname', 'http-no-redirect', 'hsts-missing', 'csp-no-scripts', 'clickjacking', 'cookie-no-secure', 'cookie-no-httponly', 'mixed-passive', 'sri-missing', 'server-version', 'cms-version', 'nosniff-missing', 'spf-missing', 'dmarc-missing', ...(PQ ? ['no-pq'] : []), 'public-supabase-key', 'vulnerable-library:jquery', 'vulnerable-library:lodash']) {
    assert.ok(ids.has(id), `missing ${id}`);
  }
  // One finding per problem, however many pages share it.
  assert.equal(r.findings.filter((f) => f.id === 'hsts-missing').length, 1);
  assert.equal(r.findings.find((f) => f.id === 'hsts-missing').scope, 'all 4 pages checked');
  assert.equal(r.findings.find((f) => f.id === 'clickjacking').scope, '3 of 4 pages checked');
  // robots.txt is respected.
  assert.equal(site.seen.filter((p) => p.startsWith('/private')).length, 0);
  assert.equal(r.pages.length, 4);
  // Keys found in the code never appear in the report.
  const json = JSON.stringify(r);
  assert.ok(!json.includes(site.service.split('.')[1]));
  assert.ok(!json.includes(site.anon.split('.')[1]));
  const lib = r.findings.find((f) => f.id === 'vulnerable-library:jquery');
  assert.match(lib.title, /^jQuery 3\.4\.1 has 2 known/);
  assert.match(lib.fix, /WordPress/);
  assert.equal(r.findings.find((f) => f.id === 'vulnerable-library:lodash').severity, 'high');
  assert.match(r.findings.find((f) => f.id === 'vulnerable-library:lodash').fix, /4\.17\.19/);
  assert.equal(r.platform.hosting, 'Apache');
  assert.equal(r.fixPlan.headers.preferred, 'apache');
  assert.match(r.fixPlan.headers.formats[0].code, /Header always set Strict-Transport-Security "max-age=31536000"/);
  assert.equal(r.fixPlan.dns.spf.value, 'v=spf1 -all');
  assert.equal(r.checks.length, 37);
  assert.equal(r.checks.find((c) => c.id === 'exposed-files').status, 'skip');
  assert.equal(r.checks.find((c) => c.id === 'service-keys').status, 'critical');
  assert.equal(r.checks.find((c) => c.id === 'tls13').status, 'pass');
  assert.deepEqual(r.thirdParties.map((x) => x.domain).sort(), ['cdn.jsdelivr.net', 'www.googletagmanager.com']);
  assert.match(r.summary.text, /^Grade F \(0\/100\)\. .* The first fix: A server-side key is published in the site code\./);
});

test('fixed site gets a good grade; the score counts fixes, not pages', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({ redirect: true, clean: true });
  t.after(() => site.close());
  const r = await scanFixture(site, {
    resolver: F.mockResolver({
      'localhost|TXT': { status: 0, ad: true, answers: [{ type: 16, data: '"v=spf1 -all"' }] },
      '_dmarc.localhost|TXT': { status: 0, ad: true, answers: [{ type: 16, data: '"v=DMARC1; p=reject"' }] },
      'localhost|A': { status: 0, ad: true, answers: [{ type: 1, data: '127.0.0.1' }] },
      'localhost|CAA': { status: 0, ad: true, answers: [{ type: 257, data: '0 issue "letsencrypt.org"' }] },
      'old.localhost|A': { status: 0, ad: true, answers: [{ type: 1, data: '127.0.0.1' }] },
    }),
  });
  const real = r.findings.filter((f) => f.severity !== 'info').map((f) => f.id);
  assert.deepEqual(real, PQ ? ['no-pq'] : []);
  assert.equal(r.score, PQ ? 94 : 100);
  assert.equal(r.grade, 'A');
  assert.equal(r.fixPlan.headers, null);
});

test('owner checks: exposed files, open Supabase tables and Firebase, without copying data', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({ exposed: true });
  t.after(() => site.close());
  const r = await scanFixture(site, {
    deep: true,
    skipSubdomains: true,
    supabaseUrlFor: (ref) => `https://localhost:${site.port}/sb/${ref}`,
    firebaseUrlFor: () => `https://localhost:${site.port}/fb`,
  });
  const byId = Object.fromEntries(r.findings.map((f) => [f.id, f]));
  assert.equal(r.deep, true);
  assert.equal(byId['exposed-git'].severity, 'critical');
  assert.match(byId['exposed-env'].evidence[0].text, /holds APP_KEY, DB_PASSWORD, STRIPE_SECRET_KEY/);
  assert.match(byId['user-enumeration'].evidence[0].text, /lists 2 users/);
  const tables = byId['open-supabase-table'];
  assert.equal(tables.severity, 'critical');
  assert.deepEqual(tables.affected.sort(), ['products (12 rows)', 'profiles (1,240 rows)']);
  assert.ok(byId['open-firebase-rtdb']);
  assert.equal(r.checks.find((c) => c.id === 'exposed-files').status, 'critical');
  assert.equal(r.checks.find((c) => c.id === 'open-database').status, 'critical');
  // Tables were only asked for a count: no GET on any table, and nothing from the files in the report.
  assert.ok(site.methods.filter((m) => !m.endsWith('/rest/v1/')).every((m) => m.startsWith('HEAD ')), site.methods.join(', '));
  const json = JSON.stringify(r);
  for (const secret of ['hunter2', 'sk_test_zzz', site.deepAnon.split('.')[1], 'alice-owner', 'bob-writer']) assert.ok(!json.includes(secret), secret);
});

test('owner checks ignore sites that answer every address with a page', async (t) => {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    // Worst case: every address answers 200 with a page that even mentions the words the probes look for.
    res.end(req.url.includes('.env') ? 'APP_KEY=1\nDB_PASSWORD=2\n<html>' : '<!doctype html><html><body>Welcome! define(\'DB_PASSWORD\') CREATE TABLE ref: refs/heads/main</body></html>');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  const { request: rq } = require('../src/web/net');
  const found = await probeFiles(`http://127.0.0.1:${srv.address().port}`, (u, o) => rq(u, { policy: LOCAL, ...o }));
  assert.deepEqual(found, []);
});

test('optional AI summary is used when available and ignored when it fails', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({ redirect: true, clean: true });
  t.after(() => site.close());
  let prompt = '';
  const ok = await scanFixture(site, {
    skipSubdomains: true,
    ai: { apiKey: 'test', model: 'm', fetchJson: async (u, o) => ((prompt = o.body.messages[0].content), { content: [{ type: 'text', text: 'The site is in good shape.' }] }) },
  });
  assert.deepEqual(ok.summary, { text: 'The site is in good shape.', ai: true, model: 'm' });
  assert.ok(!prompt.includes('<html'), 'the model gets titles, not page content');
  const broken = await scanFixture(site, { skipSubdomains: true, ai: { apiKey: 'test', model: 'm', fetchJson: async () => { throw new Error('down'); } } });
  assert.equal(broken.summary.ai, false);
});

function sse(port, url, extra = '') {
  return new Promise((resolve, reject) => {
    http.get(`http://127.0.0.1:${port}/api/scan?url=${encodeURIComponent(url)}${extra}`, (res) => {
      let buf = '';
      res.on('data', (c) => (buf += c));
      res.on('end', () => resolve(buf.split('\n\n').filter((b) => b.startsWith('event:')).map((b) => ({ event: b.split('\n')[0].slice(7), data: JSON.parse(b.split('\n')[1].slice(6)) }))));
    }).on('error', reject);
  });
}
const getRaw = (port, p) =>
  new Promise((resolve, reject) => {
    http.get(`http://127.0.0.1:${port}${p}`, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    }).on('error', reject);
  });

test('web service: scan, share link, cache, limits, own security headers', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({});
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-data-'));
  const { server, app, port } = await startServer({
    port: 0, host: '127.0.0.1', dataDir, log: () => {},
    env: { VAGLIO_RATE_LIMIT: '2', VAGLIO_BOARD_REFRESH_HOURS: '0' },
    scanOptions: { policy: LOCAL, ca: site.cert, httpPort: site.httpPort, resolver: F.mockResolver(), fetchJson: F.mockFetchJson(), skipSubdomains: true },
  });
  t.after(() => {
    server.close();
    app.close();
    site.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const events = await sse(port, `localhost:${site.port}`);
  assert.ok(events.some((e) => e.event === 'progress'));
  const done = events.find((e) => e.event === 'done');
  assert.ok(done, JSON.stringify(events.slice(-2)));
  const report = await getRaw(port, `/api/report/${done.data.id}`);
  assert.equal(report.status, 200);
  assert.equal(JSON.parse(report.body).grade, 'F');
  assert.equal((await getRaw(port, `/r/${done.data.id}`)).status, 200);
  const badge = await getRaw(port, `/badge/${done.data.id}.svg`);
  assert.equal(badge.status, 200);
  assert.equal(badge.headers['content-type'], 'image/svg+xml; charset=utf-8');
  assert.equal(badge.headers['cross-origin-resource-policy'], 'cross-origin');
  assert.match(badge.body, /^<svg[^>]+role="img"[^>]+aria-label="vaglio security grade F, 0 out of 100, for localhost/);
  assert.equal((await getRaw(port, '/badge/00000000-0000-0000-0000-000000000000.svg')).status, 404);

  // Same site again within a minute: served from cache, not counted.
  const again = await sse(port, `localhost:${site.port}/`);
  assert.deepEqual(again.map((e) => e.event), ['done']);
  assert.equal(again[0].data.cached, true);

  // Invalid and blocked targets are refused before anything runs.
  for (const bad of ['', 'not a site']) assert.equal((await sse(port, bad))[0].event, 'failed');

  // Rate limit: the second real scan is allowed, the third is refused.
  const second = await sse(port, `127.0.0.1:${site.port}`);
  assert.ok(second.some((e) => e.event === 'done' || e.event === 'failed'));
  const third = await sse(port, `localhost:${site.port}/about`);
  assert.equal(third[0].event, 'failed');
  assert.match(third[0].data.message, /last 10 minutes/);

  const home = await getRaw(port, '/');
  assert.equal(home.status, 200);
  assert.match(home.headers['content-security-policy'], /default-src 'none'; script-src 'self'/);
  assert.equal(home.headers['x-frame-options'], 'DENY');
  assert.equal(home.headers['x-content-type-options'], 'nosniff');
  assert.equal(home.headers.server, undefined);
  for (const p of ['/../package.json', '/fonts/../../package.json', '/api/report/../../etc/passwd', '/api/report/not-an-id', '/nope']) {
    assert.equal((await getRaw(port, p)).status, 404, p);
  }
  assert.equal((await getRaw(port, '/fonts/atkinson-hyperlegible-next-latin-400-normal.woff2')).headers['content-type'], 'font/woff2');
});

test('web service: owner checks need the DNS record', { skip: !hasOpenssl && 'openssl not available' }, async (t) => {
  const site = await F.start({ exposed: true });
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-verify-'));
  const txt = {};
  const resolver = async (name, type) => (type === 'TXT' && txt[name] ? { status: 0, ad: false, answers: [{ type: 16, data: `"${txt[name]}"` }] } : F.mockResolver()(name, type));
  const { server, app, port } = await startServer({
    port: 0, host: '127.0.0.1', dataDir, log: () => {},
    env: { VAGLIO_SECRET: 'test-secret', VAGLIO_BOARD_REFRESH_HOURS: '0' },
    scanOptions: { policy: LOCAL, ca: site.cert, httpPort: site.httpPort, resolver, fetchJson: F.mockFetchJson(), skipSubdomains: true, supabaseUrlFor: (ref) => `https://localhost:${site.port}/sb/${ref}` },
  });
  t.after(() => { server.close(); app.close(); site.close(); fs.rmSync(dataDir, { recursive: true, force: true }); });

  const v = JSON.parse((await getRaw(port, `/api/verify?host=${encodeURIComponent(`localhost:${site.port}`)}`)).body);
  assert.deepEqual(v, { name: '_vaglio.localhost', type: 'TXT', value: verificationToken('test-secret', 'localhost') });
  const denied = await sse(port, `localhost:${site.port}`, '&deep=1');
  assert.equal(denied[0].event, 'failed');
  assert.equal(denied[0].data.verify.value, v.value);
  assert.equal(site.seen.filter((p) => p === '/.env').length, 0, 'nothing probed before verification');

  txt['_vaglio.localhost'] = v.value;
  const ok = await sse(port, `localhost:${site.port}`, '&deep=1');
  const done = ok.find((e) => e.event === 'done');
  assert.ok(done, JSON.stringify(ok.slice(-1)));
  const report = JSON.parse((await getRaw(port, `/api/report/${done.data.id}`)).body);
  assert.equal(report.deep, true);
  assert.ok(report.findings.some((f) => f.id === 'exposed-env'));
  assert.ok(report.findings.some((f) => f.id === 'open-supabase-table'));

  // A repeat right away reuses the result; "Scan again" (fresh=1) always runs a new scan.
  const repeat = await sse(port, `localhost:${site.port}`, '&deep=1');
  assert.deepEqual(repeat.map((e) => e.event), ['done']);
  assert.equal(repeat[0].data.id, done.data.id);
  const fresh = await sse(port, `localhost:${site.port}`, '&deep=1&fresh=1');
  const freshDone = fresh.find((e) => e.event === 'done');
  assert.ok(fresh.some((e) => e.event === 'progress'), 'a fresh scan really runs');
  assert.notEqual(freshDone.data.id, done.data.id);
  assert.equal(freshDone.data.cached, undefined);
});
