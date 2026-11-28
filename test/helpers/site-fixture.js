'use strict';
// Local test site: one HTTPS server with typical problems, one plain HTTP server.
const https = require('node:https'), http = require('node:http'), fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { execFileSync } = require('node:child_process');
function b64url(o) { return Buffer.from(JSON.stringify(o)).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'); }
function jwt(payload) { return `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.${'s'.repeat(43)}`; }
exports.start = async function start(variant = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-site-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/k.pem`, '-out', `${dir}/c.pem`, '-days', '30', '-subj', '/CN=localhost/O=Local Test CA', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  const key = fs.readFileSync(`${dir}/k.pem`), cert = fs.readFileSync(`${dir}/c.pem`);
  let port;
  const base = () => `https://localhost:${port}`;
  const service = jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'service_role', iat: 1700000000, exp: 2000000000 });
  const anon = jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'anon', iat: 1700000000, exp: 2000000000 });
  const page = (title, extra = '') => `<!doctype html><html><head><title>${title}</title>
<meta name="generator" content="WordPress 6.1.1">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.4.1"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>
<script src="/assets/index-AbC123xy.js"></script>${variant.exposed ? '<script src="/assets/deep.js"></script>' : ''}
<script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ"></script>
<link rel="stylesheet" href="/style.css"></head><body>
<a href="/about">About</a> <a href="/blog/post-1">Post</a> <a href="/private/secret">Private</a> <a href="https://elsewhere.example/">Out</a>
<img src="http://images.example.net/logo.png">
${extra}</body></html>`;
  const goodHeaders = {
    'content-type': 'text/html; charset=utf-8',
    'strict-transport-security': 'max-age=63072000',
    'content-security-policy': "default-src 'self'; script-src 'self' https://www.googletagmanager.com; frame-ancestors 'self'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=()',
    server: 'nginx',
  };
  const cleanPage = (title) => `<!doctype html><html><head><title>${title}</title>
<script src="/assets/app.js"></script><script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ"></script></head><body>
<a href="/about">About</a> <a href="/blog/post-1">Post</a><form action="/subscribe" method="post"><input name="email"></form></body></html>`;
  const cleanRoutes = {
    '/': () => [200, { ...goodHeaders, 'set-cookie': ['sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax'] }, cleanPage('Home')],
    '/about': () => [200, goodHeaders, cleanPage('About')],
    '/blog/post-1': () => [200, goodHeaders, cleanPage('Post 1')],
    '/assets/app.js': () => [200, { 'content-type': 'application/javascript' }, 'document.title;'],
  };
  const routes = {
    '/': () => [200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': 'upgrade-insecure-requests', server: 'Apache/2.4.41 (Ubuntu)', 'set-cookie': ['PHPSESSID=abc123; path=/', 'theme=dark; path=/; Secure'] }, page('Home', '<form action="http://localhost/subscribe" method="post"><input name="email"></form>')],
    '/about': () => [200, { 'content-type': 'text/html', 'content-security-policy': 'upgrade-insecure-requests', server: 'Apache/2.4.41 (Ubuntu)' }, page('About')],
    '/blog/post-1': () => [200, { 'content-type': 'text/html', 'content-security-policy': 'upgrade-insecure-requests', server: 'Apache/2.4.41 (Ubuntu)', 'x-frame-options': 'SAMEORIGIN' }, page('Post 1')],
    '/blog/post-2': () => [200, { 'content-type': 'text/html', 'content-security-policy': 'upgrade-insecure-requests', server: 'Apache/2.4.41 (Ubuntu)' }, page('Post 2')],
    '/private/secret': () => [200, { 'content-type': 'text/html' }, page('Should never be read')],
    '/robots.txt': () => [200, { 'content-type': 'text/plain' }, `User-agent: *\nDisallow: /private\nSitemap: ${base()}/sitemap.xml\n`],
    '/sitemap.xml': () => [200, { 'content-type': 'application/xml' }, `<?xml version="1.0"?><urlset><url><loc>${base()}/about</loc></url><url><loc>${base()}/blog/post-2</loc></url><url><loc>${base()}/private/x</loc></url></urlset>`],
    '/assets/index-AbC123xy.js': () => [200, { 'content-type': 'application/javascript' }, `const sb=createClient("https://abcdefghijklmnop.supabase.co","${anon}");const admin="${service}";fetch("/api/x");`],
    '/wp-includes/js/jquery/jquery.min.js': () => [200, { 'content-type': 'application/javascript' }, '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */'],
    '/style.css': () => [200, { 'content-type': 'text/css' }, 'body{}'],
  };
  // Owner-check targets: exposed files, a Supabase project and a Firebase database (variant.exposed).
  const ref = 'qwertyuiopasdfghjklz';
  const deepAnon = jwt({ iss: 'supabase', ref, role: 'anon', iat: 1700000000, exp: 2000000000 });
  const counts = { profiles: 1240, products: 12 };
  const methods = [];
  const exposedRoutes = {
    '/.git/HEAD': () => [200, { 'content-type': 'text/plain' }, 'ref: refs/heads/main\n'],
    '/.env': () => [200, { 'content-type': 'text/plain' }, 'APP_KEY=base64:abc\nDB_PASSWORD=hunter2-super-secret\nSTRIPE_SECRET_KEY=sk_test_zzz\n'],
    '/wp-json/wp/v2/users': () => [200, { 'content-type': 'application/json' }, JSON.stringify([{ id: 1, slug: 'alice-owner' }, { id: 2, slug: 'bob-writer' }])],
    '/assets/deep.js': () => [200, { 'content-type': 'application/javascript' }, `const s=createClient("https://${ref}.supabase.co","${deepAnon}");s.from("profiles").select();const fb={databaseURL:"https://demo-app-default-rtdb.firebaseio.com"};`],
  };
  const sbHandler = (req, res, u) => {
    methods.push(`${req.method} ${u.pathname}`);
    if (req.headers.apikey !== deepAnon) { res.writeHead(401); return res.end(); }
    if (u.pathname === `/sb/${ref}/rest/v1/`) {
      res.writeHead(200, { 'content-type': 'application/openapi+json' });
      return res.end(JSON.stringify({ paths: { '/': {}, '/profiles': {}, '/products': {}, '/private_notes': {}, '/rpc/do_thing': {} } }));
    }
    const table = u.pathname.split('/').pop();
    if (counts[table] !== undefined && req.method === 'HEAD') { res.writeHead(206, { 'content-range': `0-0/${counts[table]}` }); return res.end(); }
    res.writeHead(401);
    res.end();
  };
  // Infected-site variant: injected code, a drainer, a listed resource, a seed-phrase form, an upload form.
  const uploads = {}; // path -> { body, type }
  const infectedPage = () => `<!doctype html><html><head><title>DeFi Rewards</title>
<script src="https://bad-cdn-domain.example/p.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@walletconnect/sign-client@2/dist/index.min.js"></script>
<script src="https://unpkg.com/@lottiefiles/lottie-player@latest/dist/lottie-player.js"></script>
<script>var _0x1a2b=['\\x68\\x69'];eval(atob('dmFyIHM9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgic2NyaXB0Iik7'));document.createElement('script').src='x';</script>
<script>if(/android|iphone/i.test(navigator.userAgent)&&document.referrer){location.href='https://evil-phish.example/go';}</script>
</head><body>
<h1>Connect your wallet to claim</h1>
<iframe src="https://evil-phish.example/frame" width="1" height="1"></iframe>
<form action="/recover" method="post"><label>Enter your 12-word recovery phrase</label><textarea name="seed_phrase"></textarea><input type="submit"></form>
<form action="/upload" method="post" enctype="multipart/form-data"><input type="file" name="avatar"><input type="text" name="name"><input type="submit"></form>
<script src="/drainer.js"></script>
</body></html>`;
  const infectedRoutes = {
    '/': () => [200, { 'content-type': 'text/html; charset=utf-8', server: 'Apache' }, infectedPage()],
    '/drainer.js': () => [200, { 'content-type': 'application/javascript' }, `async function run(p){await p.request({method:'eth_sendTransaction'});const a='0x'+'ab'.repeat(20);fetch('https://api.telegram.org/bot'+'123456:AAFakeTokenFakeTokenFakeTokenFakeToken00');fetch('https://api.debank.com/x');document.addEventListener('contextmenu',e=>e.preventDefault());}window.ethereum&&run(window.ethereum);setApprovalForAll;signTypedData_v4;`],
  };
  const seen = [];
  const handler = (req, res) => {
    const u = new URL(req.url, 'https://x');
    seen.push(u.pathname);
    if (variant.infected) {
      if (u.pathname === '/upload' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const raw = Buffer.concat(chunks).toString('latin1');
          const m = /filename="([^"]+)"[\s\S]*?\r\n\r\n([\s\S]*?)\r\n--/.exec(raw);
          if (m) {
            const fn = m[1].replace(/[^\w.-]/g, '');
            uploads[`/uploads/${fn}`] = { body: m[2], type: /\.html?$/.test(fn) ? 'text/html' : /\.svg$/.test(fn) ? 'image/svg+xml' : 'application/octet-stream' };
            res.writeHead(200, { 'content-type': 'text/html' });
            return res.end(`<html>Uploaded to /uploads/${fn}</html>`);
          }
          res.writeHead(200); res.end('ok');
        });
        return;
      }
      if (uploads[u.pathname]) {
        const f = uploads[u.pathname];
        // Simulate a server that executes .php: return the marker as if PHP ran.
        if (variant.executesPhp && /\.php$/.test(u.pathname)) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(f.body.replace(/<\?php echo "([^"]+)"; \?>/g, '$1')); }
        res.writeHead(200, { 'content-type': f.type }); return res.end(f.body);
      }
      if (infectedRoutes[u.pathname]) { const [s, hd, bd] = infectedRoutes[u.pathname](); res.writeHead(s, hd); return res.end(bd); }
      if (u.pathname === '/robots.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('User-agent: *\n'); }
      res.writeHead(404, { 'content-type': 'text/html' }); return res.end('<html>not found</html>');
    }
    if (variant.exposed && u.pathname.startsWith('/sb/')) return sbHandler(req, res, u);
    if (variant.exposed && u.pathname === '/fb/.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"users":true,"orders":true}'); }
    if (variant.exposed && exposedRoutes[u.pathname]) {
      const [st, hd, bd] = exposedRoutes[u.pathname]();
      res.writeHead(st, hd);
      return res.end(bd);
    }
    const r = (variant.clean && cleanRoutes[u.pathname]) || (!variant.clean || ['/robots.txt', '/sitemap.xml'].includes(u.pathname) ? routes[u.pathname] : null);
    if (!r) { res.writeHead(404, { 'content-type': 'text/html' }); return res.end('<html>not found</html>'); }
    const [status, headers, body] = r();
    res.writeHead(status, headers);
    res.end(body);
  };
  const server = https.createServer({ key, cert, ecdhCurve: 'X25519', minVersion: 'TLSv1.2' }, handler);
  server.on('tlsClientError', () => {});
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  const plain = http.createServer((req, res) => {
    if (variant.redirect) { res.writeHead(301, { location: `${base()}/` }); return res.end(); }
    res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html>plain</html>');
  });
  await new Promise((r) => plain.listen(0, '127.0.0.1', r));
  return { port, httpPort: plain.address().port, cert, seen, service, anon, deepAnon, ref, methods, uploads, close() { server.close(); plain.close(); server.closeAllConnections && server.closeAllConnections(); } };
};
exports.mockResolver = (overrides = {}) => async (name, type) => {
  const key = `${name}|${type}`;
  if (overrides[key]) return overrides[key];
  if (type === 'A' && name === 'old.localhost') return { status: 3, ad: false, answers: [{ name, type: 5, data: 'gone-site.github.io.' }] };
  if (type === 'A') return { status: 0, ad: false, answers: [{ name, type: 1, data: '127.0.0.1' }] };
  return { status: 0, ad: false, answers: [] };
};
exports.mockFetchJson = (calls = []) => async (url, opts = {}) => {
  calls.push(url);
  if (url.startsWith('https://crt.sh/')) return [{ name_value: 'localhost\nwww.localhost\nold.localhost\n*.localhost' }];
  if (url.endsWith('/v1/querybatch')) return { results: opts.body.queries.map((q) => (q.package.name === 'jquery' ? { vulns: [{ id: 'GHSA-gxr4-xjj5-5px2' }, { id: 'GHSA-jpcq-cgw6-v4j6' }] } : q.package.name === 'lodash' ? { vulns: [{ id: 'GHSA-p6mc-m468-83gw' }] } : {})) };
  if (url.includes('/v1/vulns/GHSA-gxr4')) return { id: 'GHSA-gxr4-xjj5-5px2', aliases: ['CVE-2020-11022'], summary: 'Potential XSS vulnerability in jQuery', database_specific: { severity: 'MODERATE' }, affected: [{ package: { name: 'jquery' }, ranges: [{ events: [{ introduced: '1.2' }, { fixed: '3.5.0' }] }] }] };
  if (url.includes('/v1/vulns/GHSA-jpcq')) return { id: 'GHSA-jpcq-cgw6-v4j6', aliases: ['CVE-2020-11023'], summary: 'Potential XSS vulnerability in jQuery', database_specific: { severity: 'MODERATE' }, affected: [{ package: { name: 'jquery' }, ranges: [{ events: [{ introduced: '1.0.3' }, { fixed: '3.5.0' }] }] }] };
  if (url.includes('/v1/vulns/GHSA-p6mc')) return { id: 'GHSA-p6mc-m468-83gw', aliases: ['CVE-2020-8203'], summary: 'Prototype Pollution in lodash', database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.19' }] }] }] };
  throw new Error(`unexpected ${url}`);
};
