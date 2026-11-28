'use strict';
// The vaglio web service. No dependencies: Node's own http server, files on disk for reports.
//
// Environment:
//   PORT                 port to listen on (default 8080)
//   VAGLIO_DATA_DIR      where reports are kept (default ./data). Mount a volume here to keep them across deploys.
//   VAGLIO_MAX_PAGES     pages per scan (default 20)
//   VAGLIO_RATE_LIMIT    scans per visitor per 10 minutes (default 6)
//   VAGLIO_CONCURRENT    scans running at the same time (default 3)
//   VAGLIO_TRUST_PROXY   set to 1 behind a proxy (Railway, Render, Fly…) so the visitor address is read from X-Forwarded-For
//   VAGLIO_KEEP_DAYS     delete reports older than this (default 30)
//   VAGLIO_CACHE_SECONDS reuse a scan of the same address started this recently (default 60, 0 = never)
//   ANTHROPIC_API_KEY    optional: lets Claude write the summary paragraph. Grades never depend on it.
//   VAGLIO_AI_MODEL      model for that summary (default claude-haiku-5-5)
//   VAGLIO_BOARD_REFRESH_HOURS  how often the post-quantum board is measured again (default 24, 0 = never)
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { scanSite, normalizeTarget, ScanError, STEPS } = require('./site');
const { runBoard, parseList, readBoard, DEFAULT_LIST } = require('../board');
const { makeLookup } = require('./net');
const { makeResolver, txtValue } = require('./dns');
const { verificationToken } = require('./deep');

const PUBLIC = path.join(__dirname, '..', '..', 'public');
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.png': 'image/png', '.ico': 'image/x-icon',
};
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
};

function createApp(options = {}) {
  const env = options.env || process.env;
  let dataDir = path.resolve(options.dataDir || env.VAGLIO_DATA_DIR || path.join(process.cwd(), 'data'));
  let reportsDir = path.join(dataDir, 'reports');
  try {
    fs.mkdirSync(reportsDir, { recursive: true });
    fs.accessSync(reportsDir, fs.constants.W_OK);
  } catch (e) {
    // A mounted volume owned by another user, for example. Keep working, but say that reports will not survive a restart.
    const fallback = path.join(require('node:os').tmpdir(), 'vaglio-data');
    process.stderr.write(`vaglio: cannot write to ${reportsDir} (${e.code}); keeping reports in ${fallback} instead, they will be lost on restart\n`);
    dataDir = fallback;
    reportsDir = path.join(dataDir, 'reports');
    fs.mkdirSync(reportsDir, { recursive: true });
  }
  const maxPages = Math.max(1, Math.min(Number(env.VAGLIO_MAX_PAGES) || 20, 100));
  const perVisitor = Math.max(1, Number(env.VAGLIO_RATE_LIMIT) || 6);
  const maxRunning = Math.max(1, Number(env.VAGLIO_CONCURRENT) || 3);
  const trustProxy = env.VAGLIO_TRUST_PROXY === '1' || options.trustProxy === true;
  const keepDays = Math.max(1, Number(env.VAGLIO_KEEP_DAYS) || 30);
  // Only protects against the same scan being started many times at once (double clicks, a shared link).
  // "Scan again" always asks for a fresh scan.
  const cacheSeconds = Math.max(0, Number(env.VAGLIO_CACHE_SECONDS ?? 60) || 0);
  const ai = env.ANTHROPIC_API_KEY ? { apiKey: env.ANTHROPIC_API_KEY, model: env.VAGLIO_AI_MODEL || 'claude-haiku-5-5' } : null;
  const scanOptions = options.scanOptions || {};
  const log = options.log || ((o) => process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), ...o })}\n`));

  // Post-quantum board: the snapshot shipped in the repository, replaced by fresh measurements when they exist.
  const boardFile = path.join(dataDir, 'board.json');
  const boardSnapshot = path.join(__dirname, '..', '..', 'boards', 'finance.json');
  const currentBoard = () => readBoard(boardFile) || readBoard(boardSnapshot);
  const refreshHours = env.VAGLIO_BOARD_REFRESH_HOURS === undefined ? 24 : Number(env.VAGLIO_BOARD_REFRESH_HOURS) || 0;
  let boardTimer = null;
  let boardRunning = false;
  const refreshBoard = async () => {
    if (boardRunning) return;
    boardRunning = true;
    try {
      const list = parseList(fs.readFileSync(DEFAULT_LIST, 'utf8'));
      const b = await runBoard(list, { lookup: makeLookup({}), concurrency: 4 });
      if (env.VAGLIO_BOARD_FROM) b.measuredFrom = env.VAGLIO_BOARD_FROM;
      fs.writeFileSync(boardFile, JSON.stringify(b));
      log({ event: 'board', sites: b.entries.length, pq: b.entries.filter((e) => e.pq).length, ms: b.ms });
    } catch (e) {
      log({ event: 'board-error', message: String(e && e.message) });
    } finally {
      boardRunning = false;
    }
  };
  if (refreshHours > 0) {
    const last = currentBoard();
    const age = last ? Date.now() - Date.parse(last.measuredAt) : Infinity;
    const first = setTimeout(refreshBoard, age > refreshHours * 3600000 ? 60000 : refreshHours * 3600000 - age);
    first.unref();
    boardTimer = setInterval(refreshBoard, refreshHours * 3600000);
    boardTimer.unref();
  }

  // Owners prove a domain is theirs with a TXT record holding a token derived from this secret.
  let secret = env.VAGLIO_SECRET || '';
  if (!secret) {
    const f = path.join(dataDir, 'secret');
    try {
      secret = fs.readFileSync(f, 'utf8').trim();
    } catch {
      secret = crypto.randomBytes(32).toString('hex');
      fs.writeFileSync(f, secret, { mode: 0o600 });
    }
  }
  const resolver = scanOptions.resolver || makeResolver();
  const verification = (apex) => ({ name: `_vaglio.${apex}`, type: 'TXT', value: verificationToken(secret, apex) });
  const isVerified = async (apex) => {
    const want = verification(apex).value;
    try {
      const r = await resolver(`_vaglio.${apex}`, 'TXT');
      return r.answers.some((a) => a.type === 16 && txtValue(a.data).trim() === want);
    } catch {
      return false;
    }
  };

  const recent = new Map(); // visitor -> [timestamps]
  const cache = new Map(); // normalized target -> { id, at }
  let running = 0;
  const waiting = [];

  const visitorOf = (req) => {
    const fwd = trustProxy ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '';
    const ip = fwd || req.socket.remoteAddress || 'unknown';
    // Kept only as a hash, in memory, for the rate limit.
    return crypto.createHash('sha256').update(ip).digest('hex').slice(0, 16);
  };
  const allow = (visitor) => {
    const now = Date.now();
    const list = (recent.get(visitor) || []).filter((t) => now - t < 10 * 60 * 1000);
    if (list.length >= perVisitor) {
      recent.set(visitor, list);
      return Math.ceil((10 * 60 * 1000 - (now - list[0])) / 60000);
    }
    list.push(now);
    recent.set(visitor, list);
    return 0;
  };
  const acquire = () =>
    new Promise((resolve, reject) => {
      if (running < maxRunning) {
        running++;
        return resolve();
      }
      if (waiting.length >= 20) return reject(new ScanError('The scanner is busy right now. Try again in a minute.'));
      waiting.push(resolve);
    });
  const release = () => {
    const next = waiting.shift();
    if (next) next();
    else running--;
  };

  const saveReport = (report) => {
    const id = crypto.randomUUID();
    fs.writeFileSync(path.join(reportsDir, `${id}.json`), JSON.stringify({ id, ...report }));
    return id;
  };
  const loadReport = (id) => {
    if (!ID.test(id)) return null;
    try {
      return JSON.parse(fs.readFileSync(path.join(reportsDir, `${id}.json`), 'utf8'));
    } catch {
      return null;
    }
  };
  const prune = () => {
    const limit = Date.now() - keepDays * 86400000;
    for (const f of fs.readdirSync(reportsDir)) {
      const p = path.join(reportsDir, f);
      try {
        if (fs.statSync(p).mtimeMs < limit) fs.rmSync(p);
      } catch {
        /* already gone */
      }
    }
  };
  prune();
  const pruneTimer = setInterval(prune, 6 * 3600 * 1000);
  pruneTimer.unref();

  // A small image of a report's grade, for owners who want to show it. It links nowhere by itself;
  // the snippet on the report page wraps it in a link to that same report.
  const GRADE_COLORS = { A: '#2e6b4a', B: '#4a6b2e', C: '#8a5a00', D: '#b9400d', F: '#9b1c1c' };
  const badge = (r) => {
    const right = `${r.grade} ${r.score}/100`;
    const lw = 52;
    const rw = 14 + right.length * 7;
    const esc = (x) => String(x).replace(/[<>&"']/g, (c) => `&#${c.charCodeAt(0)};`);
    const label = `vaglio security grade ${r.grade}, ${r.score} out of 100, for ${r.host}, scanned ${String(r.scannedAt).slice(0, 10)}`;
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + rw}" height="20" role="img" aria-label="${esc(label)}"><title>${esc(label)}</title><rect width="${lw}" height="20" rx="3" fill="#14262b"/><rect x="${lw - 3}" width="${rw + 3}" height="20" rx="3" fill="${GRADE_COLORS[r.grade] || '#46595e'}"/><rect x="${lw - 3}" width="3" height="20" fill="${GRADE_COLORS[r.grade] || '#46595e'}"/><g fill="#f2f4f1" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="8" y="14">vaglio</text><text x="${lw + 7}" y="14" font-weight="bold">${esc(right)}</text></g></svg>`;
  };

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
    res.end(body);
  };
  const sendJson = (res, status, obj) => send(res, status, JSON.stringify(obj), { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });

  const serveFile = (res, rel, cacheable) => {
    const file = path.resolve(PUBLIC, `.${rel}`);
    if (!file.startsWith(PUBLIC + path.sep)) return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
    const type = TYPES[path.extname(file)];
    let body;
    try {
      body = fs.readFileSync(file);
    } catch {
      return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
    }
    if (!type) return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
    send(res, 200, body, { 'content-type': type, 'cache-control': cacheable ? 'public, max-age=604800, immutable' : 'no-cache' });
  };

  async function handleScan(req, res, url) {
    const input = url.searchParams.get('url') || '';
    const uploadTest = url.searchParams.get('upload') === '1';
    const deep = url.searchParams.get('deep') === '1' || uploadTest;
    const fresh = url.searchParams.get('fresh') === '1';
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      'x-accel-buffering': 'no',
    });
    let open = true;
    req.on('close', () => {
      open = false;
    });
    const emit = (event, data) => {
      if (open) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    const keepAlive = setInterval(() => open && res.write(': keep-alive\n\n'), 15000);
    const finish = () => {
      clearInterval(keepAlive);
      if (open) res.end();
    };

    let key;
    let apex;
    try {
      const t = normalizeTarget(input, scanOptions.policy);
      key = `${t.host}${t.url.pathname === '/' ? '' : t.url.pathname}${deep ? '#deep' : ''}`;
      apex = t.apex;
    } catch (e) {
      emit('failed', { message: e instanceof ScanError ? e.message : 'That does not look like a website address.' });
      return finish();
    }
    if (uploadTest) key += '#upload';
    const hit = cache.get(key);
    if (!fresh && hit && Date.now() - hit.at < cacheSeconds * 1000 && loadReport(hit.id)) {
      emit('done', { id: hit.id, cached: true });
      return finish();
    }
    if (deep && !(await isVerified(apex))) {
      const v = verification(apex);
      emit('failed', { message: `Owner checks need proof that ${apex} is yours. Add a TXT record named ${v.name} with the value ${v.value}, wait a few minutes, then try again.`, verify: v });
      return finish();
    }
    const wait = allow(visitorOf(req));
    if (wait) {
      emit('failed', { message: `You have run ${perVisitor} scans in the last 10 minutes. Try again in about ${wait} minute${wait === 1 ? '' : 's'}.` });
      return finish();
    }
    try {
      if (running >= maxRunning) emit('queued', { position: waiting.length + 1 });
      await acquire();
    } catch (e) {
      emit('failed', { message: e.message });
      return finish();
    }
    const started = Date.now();
    try {
      const report = await scanSite(input, {
        maxPages,
        ai,
        intelDir: path.join(dataDir, 'intel'),
        env,
        ...scanOptions,
        deep,
        uploadTest,
        onProgress: (p) => emit('progress', p),
      });
      const id = saveReport(report);
      cache.set(key, { id, at: Date.now() });
      log({ event: 'scan', host: report.host, grade: report.grade, score: report.score, pages: report.pages.length, ms: Date.now() - started });
      emit('done', { id });
    } catch (e) {
      const message = e instanceof ScanError ? e.message : 'The scan stopped because of an unexpected error.';
      if (!(e instanceof ScanError)) log({ event: 'error', message: String(e && e.stack ? e.stack.split('\n')[0] : e) });
      emit('failed', { message });
    } finally {
      release();
      finish();
    }
  }

  const handler = (req, res) => {
    let url;
    try {
      url = new URL(req.url, 'http://local');
    } catch {
      return send(res, 400, 'Bad request', { 'content-type': 'text/plain' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed', { 'content-type': 'text/plain', allow: 'GET, HEAD' });
    const p = url.pathname;
    if (p === '/' || p === '/board' || /^\/r\/[0-9a-f-]{36}$/.test(p)) return serveFile(res, '/index.html', false);
    if (p === '/api/board') {
      const b = currentBoard();
      return b ? sendJson(res, 200, b) : sendJson(res, 404, { message: 'No measurements yet.' });
    }
    if (p === '/api/scan') return void handleScan(req, res, url);
    if (p === '/api/steps') return sendJson(res, 200, STEPS.map(([id, label]) => ({ id, label })));
    if (p.startsWith('/api/report/')) {
      const r = loadReport(p.slice('/api/report/'.length));
      return r ? sendJson(res, 200, r) : sendJson(res, 404, { message: 'This report does not exist or has expired.' });
    }
    if (p === '/api/verify') {
      try {
        const t = normalizeTarget(url.searchParams.get('host') || '', scanOptions.policy);
        return sendJson(res, 200, verification(t.apex));
      } catch (e) {
        return sendJson(res, 400, { message: e.message });
      }
    }
    const bm = /^\/badge\/([0-9a-f-]{36})\.svg$/.exec(p);
    if (bm) {
      const r = loadReport(bm[1]);
      if (!r) return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
      return send(res, 200, badge(r), {
        'content-type': 'image/svg+xml; charset=utf-8',
        'cache-control': 'public, max-age=86400',
        // Badges are meant to be shown on other sites.
        'cross-origin-resource-policy': 'cross-origin',
        'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
      });
    }
    if (p === '/healthz') return sendJson(res, 200, { ok: true, running, waiting: waiting.length });
    if (/^\/(app\.js|style\.css|favicon\.svg)$/.test(p)) return serveFile(res, p, false);
    if (/^\/fonts\/[\w.-]+\.(woff2|txt)$/.test(p)) return serveFile(res, p, p.endsWith('.woff2'));
    return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
  };

  return { handler, close: () => { clearInterval(pruneTimer); if (boardTimer) clearInterval(boardTimer); }, dataDir, refreshBoard };
}

function startServer(options = {}) {
  const app = createApp(options);
  const server = http.createServer(app.handler);
  server.requestTimeout = 0; // scans stream for longer than the default request timeout
  server.headersTimeout = 20000;
  const port = options.port ?? (Number(process.env.PORT) || 8080);
  return new Promise((resolve) => {
    server.listen(port, options.host || '0.0.0.0', () => resolve({ server, app, port: server.address().port }));
  });
}

module.exports = { createApp, startServer, SECURITY_HEADERS };
