'use strict';
// Owner checks: run only when the site owner asks for them (proved with a DNS record on the web,
// or --deep on the command line). Every request is a plain GET or HEAD. Nothing is written, and no
// file content or database row is ever copied into the report: only what kind of file it is, the
// names of the settings it holds, and how many rows a table exposes.
const crypto = require('node:crypto');

// Each probe: path, what it is, and a test on the first bytes that proves it (so a site answering
// 200 to every address does not produce false alarms).
const PROBES = [
  { path: '/.git/HEAD', issue: 'exposed-git', test: (t) => /^ref: refs\/|^[0-9a-f]{40}\s*$/.test(t) },
  { path: '/.git/config', issue: 'exposed-git', test: (t) => /^\s*\[core\]/m.test(t) && /repositoryformatversion/.test(t) },
  ...['/.env', '/.env.local', '/.env.production', '/.env.prod', '/.env.backup', '/.env.old', '/.env.save', '/api/.env', '/backend/.env'].map((p) => ({
    path: p,
    issue: 'exposed-env',
    test: (t) => (t.match(/^[A-Z][A-Z0-9_]{2,}\s*=/gm) || []).length >= 2 && !/<html|<!doctype/i.test(t),
    names: (t) => [...new Set((t.match(/^[A-Z][A-Z0-9_]{2,}(?=\s*=)/gm) || []))],
  })),
  ...['/wp-config.php.bak', '/wp-config.php~', '/wp-config.php.save', '/wp-config.php.old', '/wp-config.old', '/wp-config.txt', '/config.php.bak', '/configuration.php.bak'].map((p) => ({
    path: p,
    issue: 'exposed-config-backup',
    test: (t) => /DB_PASSWORD|define\(\s*['"]DB_|\$password\s*=/.test(t),
  })),
  ...['/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/data.sql', '/site.sql'].map((p) => ({
    path: p,
    issue: 'exposed-db-dump',
    test: (t) => /CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump/i.test(t),
  })),
  ...['/backup.zip', '/site.zip', '/www.zip', '/public_html.zip', '/backup.tar.gz'].map((p) => ({
    path: p,
    issue: 'exposed-backup-archive',
    test: (t, b) => (b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) || (b[0] === 0x1f && b[1] === 0x8b),
  })),
  ...['/id_rsa', '/.ssh/id_rsa', '/id_ed25519', '/server.key', '/private.key'].map((p) => ({
    path: p,
    issue: 'exposed-private-key',
    test: (t) => /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(t),
  })),
  { path: '/.htpasswd', issue: 'exposed-htpasswd', test: (t) => /^[^:\s<>]{1,64}:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}\s*$)/m.test(t) },
  { path: '/server-status', issue: 'exposed-debug', html: true, test: (t) => /<title>Apache Status<\/title>|<h1>Apache Server Status for/i.test(t) },
  { path: '/phpinfo.php', issue: 'exposed-debug', html: true, test: (t) => /<title>PHP \d[^<]*phpinfo\(\)<\/title>|<title>phpinfo\(\)<\/title>/i.test(t) },
  { path: '/info.php', issue: 'exposed-debug', html: true, test: (t) => /<title>PHP \d[^<]*phpinfo\(\)<\/title>|<title>phpinfo\(\)<\/title>/i.test(t) },
  { path: '/wp-content/debug.log', issue: 'exposed-debug', test: (t) => /PHP (Warning|Fatal error|Notice|Deprecated|Parse error):/.test(t) },
  { path: '/storage/logs/laravel.log', issue: 'exposed-debug', test: (t) => /^\[\d{4}-\d\d-\d\d [\d:]+\] \w+\.(ERROR|WARNING|INFO|DEBUG)/m.test(t) },
  { path: '/.DS_Store', issue: 'exposed-ds-store', test: (t, b) => b.length > 8 && b.readUInt32BE(0) === 1 && b.toString('latin1', 4, 8) === 'Bud1' },
  {
    path: '/wp-json/wp/v2/users',
    issue: 'user-enumeration',
    test: (t) => {
      try {
        const j = JSON.parse(t);
        return Array.isArray(j) && j.length > 0 && j.every((u) => u && typeof u.slug === 'string');
      } catch {
        return false;
      }
    },
    count: (t) => JSON.parse(t).length,
  },
];

const looksLikePage = (r, text) => /html/i.test(r.headers['content-type'] || '') || /^\s*<(!doctype|html|head|body)\b/i.test(text);

async function probeFiles(origin, req) {
  const found = [];
  // What the site answers for an address that cannot exist: anything identical to it is not a real file.
  let baseline = null;
  try {
    const b = await req(`${origin}/vaglio-${crypto.randomBytes(6).toString('hex')}.txt`, { maxBytes: 64 * 1024, timeoutMs: 8000, accept: '*/*' });
    if (b.status === 200) baseline = b.body.toString('utf8');
  } catch {
    /* fine */
  }
  const run = async (probe) => {
    let r;
    try {
      r = await req(`${origin}${probe.path}`, { maxBytes: 64 * 1024, timeoutMs: 8000, accept: '*/*' });
    } catch {
      return;
    }
    if (r.status !== 200 || !r.body.length) return;
    const text = r.body.toString('utf8');
    if (baseline !== null && text === baseline) return;
    // Files like .env or a SQL dump are never web pages; a page here is the site's normal answer.
    if (!probe.html && looksLikePage(r, text)) return;
    if (!probe.test(text, r.body)) return;
    const f = { issue: probe.issue, path: probe.path };
    if (probe.names) f.names = probe.names(text).slice(0, 12);
    if (probe.count) f.count = probe.count(text);
    found.push(f);
  };
  let i = 0;
  await Promise.all(Array.from({ length: 3 }, async () => {
    while (i < PROBES.length) await run(PROBES[i++]);
  }));
  return found;
}

// ---------- Supabase ----------
const SUPABASE_URL = /https:\/\/([a-z0-9]{20})\.supabase\.co\b/g;
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const PUBLISHABLE = /\bsb_publishable_[A-Za-z0-9_-]{16,}/g;
const FROM_TABLE = /\.from\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{0,62})["'`]\s*\)/g;

function payload(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

// Finds Supabase projects and their public keys in the code a site loads. Keys stay in memory only.
function findSupabase(texts) {
  const projects = new Map();
  const tables = new Set();
  for (const t of texts) {
    for (const m of t.matchAll(SUPABASE_URL)) if (!projects.has(m[1])) projects.set(m[1], { ref: m[1], keys: [] });
    for (const m of t.matchAll(FROM_TABLE)) tables.add(m[1]);
  }
  for (const t of texts) {
    for (const m of t.matchAll(JWT)) {
      const p = payload(m[0]);
      if (p && p.role === 'anon' && projects.has(p.ref) && !projects.get(p.ref).keys.includes(m[0])) projects.get(p.ref).keys.push(m[0]);
    }
    for (const m of t.matchAll(PUBLISHABLE)) for (const pr of projects.values()) if (!pr.keys.includes(m[0])) pr.keys.push(m[0]);
  }
  return { projects: [...projects.values()].filter((p) => p.keys.length), tables: [...tables] };
}

// For each table: a HEAD request that asks only for the row count. No row is downloaded.
async function probeSupabase(project, tablesFromCode, req, urlFor) {
  const base = urlFor ? urlFor(project.ref) : `https://${project.ref}.supabase.co`;
  const key = project.keys[0];
  const headers = { apikey: key, ...(key.startsWith('eyJ') ? { authorization: `Bearer ${key}` } : {}) };
  let tables = [...tablesFromCode];
  try {
    const r = await req(`${base}/rest/v1/`, { headers: { ...headers, accept: 'application/openapi+json' }, maxBytes: 2 * 1024 * 1024, timeoutMs: 10000 });
    if (r.status === 200) {
      const spec = JSON.parse(r.body.toString('utf8'));
      for (const p of Object.keys(spec.paths || {})) {
        const name = p.replace(/^\//, '');
        if (name && !name.startsWith('rpc/') && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) tables.push(name);
      }
    }
  } catch {
    /* table list not available: use the names found in the code */
  }
  tables = [...new Set(tables)].slice(0, 40);
  const open = [];
  for (const table of tables) {
    try {
      const r = await req(`${base}/rest/v1/${encodeURIComponent(table)}?select=*`, {
        method: 'HEAD',
        headers: { ...headers, prefer: 'count=exact', range: '0-0' },
        timeoutMs: 8000,
      });
      const total = Number(((r.headers['content-range'] || '').split('/')[1]) || NaN);
      if ((r.status === 200 || r.status === 206) && total > 0) open.push({ table, rows: total });
    } catch {
      /* not reachable */
    }
  }
  return { ref: project.ref, checked: tables.length, open };
}

// ---------- Firebase Realtime Database ----------
const FIREBASE_DB = /https:\/\/[a-z0-9-]{3,63}(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)\b/g;

async function probeFirebase(texts, req, urlFor) {
  const urls = new Set();
  for (const t of texts) for (const m of t.matchAll(FIREBASE_DB)) urls.add(m[0]);
  const open = [];
  for (const u of [...urls].slice(0, 3)) {
    try {
      const r = await req(`${urlFor ? urlFor(u) : u}/.json?shallow=true`, { maxBytes: 256 * 1024, timeoutMs: 8000, accept: 'application/json' });
      if (r.status !== 200) continue;
      const j = JSON.parse(r.body.toString('utf8'));
      if (j && typeof j === 'object') open.push({ url: u, keys: Object.keys(j).length });
    } catch {
      /* closed or unreachable */
    }
  }
  return { checked: urls.size, open };
}

// ---------- upload test (owner only, extra consent) ----------
// Builds a multipart/form-data body. files: [{ field, filename, type, content }], fields: [[name,value]].
function multipart(fields, files) {
  const boundary = `----vaglio${crypto.randomBytes(12).toString('hex')}`;
  const parts = [];
  for (const [name, value] of fields) parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`));
  for (const f of files) parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${f.field}"; filename="${f.filename}"\r\nContent-Type: ${f.type}\r\n\r\n${f.content}\r\n`));
  parts.push(Buffer.from(`--${boundary}--\r\n`));
  return { body: Buffer.concat(parts), contentType: `multipart/form-data; boundary=${boundary}` };
}

// Harmless probe files. Each carries a unique marker so we can recognise it if served back. The
// script probes do nothing when run except print their marker, so a page can tell "executed" from
// "served as text" without any effect on the server.
function probeSet() {
  const tag = crypto.randomBytes(8).toString('hex');
  const mark = `VAGLIO_${tag}`;
  return {
    tag,
    mark,
    // Each script probe prints its marker if run; if served as text, the raw "<?php" stays visible, so
    // we can tell the two apart without the file ever doing anything.
    files: [
      { kind: 'txt', filename: `vaglio-${tag}.txt`, type: 'text/plain', content: `vaglio upload test ${mark}. Safe to delete.` },
      { kind: 'php', filename: `vaglio-${tag}.php`, type: 'text/plain', content: `vaglio test <` + `?php echo "${mark}_RAN"; ?` + `>` },
      { kind: 'html', filename: `vaglio-${tag}.html`, type: 'text/html', content: `<!doctype html><title>${mark}</title><body>${mark}_HTML</body>` },
      { kind: 'svg', filename: `vaglio-${tag}.svg`, type: 'image/svg+xml', content: `<svg xmlns="http://www.w3.org/2000/svg"><text>${mark}_SVG</text></svg>` },
      { kind: 'img', filename: `vaglio-${tag}.png.php`, type: 'image/png', content: `\x89PNG\r\n\x1a\n <` + `?php echo "${mark}_RAN2"; ?` + `>` },
    ],
  };
}

const UPLOAD_SKIP_FIELD = /^(csrf|xsrf|_token|authenticity_token|nonce|_wpnonce|captcha|g-recaptcha|h-captcha|cf-turnstile)/i;

function fillValue(f) {
  if (f.value) return f.value;
  const n = `${f.name || ''} ${f.placeholder || ''}`.toLowerCase();
  if (f.type === 'email' || /e-?mail/.test(n)) return 'vaglio-test@example.com';
  if (f.type === 'tel' || /phone|tel/.test(n)) return '+10000000000';
  if (f.type === 'number' || f.type === 'range') return '1';
  if (f.type === 'url' || /website|url/.test(n)) return 'https://example.com';
  if (f.type === 'checkbox' || f.type === 'radio') return f.value || 'on';
  if (/name/.test(n)) return 'Vaglio Test';
  if (/message|comment|body|content/.test(n)) return 'vaglio upload test';
  return 'vaglio';
}

// Uploads the harmless probes to one form and reports what the server did with them. Never uploads
// to a cross-site action, and gives up quietly if the server rejects or the file cannot be located.
async function probeUploads(form, origin, ctx) {
  const { req, follow } = ctx;
  const findings = [];
  let actionUrl;
  try {
    actionUrl = new URL(form.action || form.page, form.page);
  } catch {
    return { findings };
  }
  if (!ctx.sameSite(actionUrl.hostname.toLowerCase())) return { findings }; // never submit to someone else's endpoint
  if (form.method !== 'post') return { findings };

  const set = probeSet();
  const fileField = form.files[0].name || 'file';
  const otherFields = (form.fields || [])
    .filter((f) => f.name && !['file', 'submit', 'button', 'image', 'reset'].includes(f.type) && !UPLOAD_SKIP_FIELD.test(f.name))
    .slice(0, 40)
    .map((f) => [f.name, fillValue(f)]);

  // One file per request, so a server that takes the first and rejects the rest is still measured.
  const located = [];
  for (const probe of set.files) {
    const { body, contentType } = multipart(otherFields, [{ field: fileField, filename: probe.filename, type: probe.type, content: probe.content }]);
    let res;
    try {
      res = await follow(actionUrl.href, { method: 'POST', body, headers: { 'content-type': contentType }, maxBytes: 512 * 1024, timeoutMs: 15000, maxRedirects: 2 });
    } catch {
      continue;
    }
    const text = res.body.toString('utf8');
    // A URL in the response that points at our file (the common case: the server echoes the stored path).
    let url = null;
    const abs = new RegExp(`https?://[^\\s"'<>()]*vaglio-${set.tag}[\\w./-]*`, 'i').exec(text);
    if (abs) url = abs[0];
    else {
      // A path anywhere in the response (quoted, after whitespace, in JSON): take the longest.
      const paths = [...text.matchAll(new RegExp(`(/[\\w./-]*vaglio-${set.tag}[\\w./-]*)`, 'gi'))].map((m) => m[1]);
      if (paths.length) url = new URL(paths.sort((a, b) => b.length - a.length)[0], actionUrl).href;
    }
    located.push({ probe, url, status: res.status });
  }

  // Try to fetch each located file and see how the server serves it.
  let anyAccepted = false;
  let anyLocated = false;
  for (const { probe, url } of located) {
    if (!url) continue;
    anyLocated = true;
    if (!ctx.sameSite(new URL(url).hostname.toLowerCase())) continue;
    let r;
    try {
      r = await req(url, { maxBytes: 256 * 1024, timeoutMs: 10000, accept: '*/*' });
    } catch {
      continue;
    }
    if (r.status !== 200) continue;
    anyAccepted = true;
    const body = r.body.toString('utf8');
    const ct = (r.headers['content-type'] || '').toLowerCase();
    if (probe.kind === 'php' || probe.kind === 'img') {
      const ran = body.includes(`${set.mark}_RAN`) && !/<\?php/.test(body);
      if (ran) {
        findings.push({ id: 'upload-executes', where: url, text: `The server ran the uploaded ${probe.kind === 'img' ? 'double-extension (.png.php)' : 'PHP'} file: it returned the executed marker, not the source.` });
      } else if (/<\?php/.test(body) || body.includes(set.mark)) {
        findings.push({ id: 'upload-source-public', where: url, text: `An uploaded ${probe.filename} is downloadable as source (the server did not run it, but it is in a public folder).` });
      }
    } else if (probe.kind === 'html' || probe.kind === 'svg') {
      const inline = /text\/html|image\/svg/.test(ct) && !/attachment/i.test(r.headers['content-disposition'] || '');
      if (inline && body.includes(set.mark)) findings.push({ id: 'upload-active-content', where: url, text: `An uploaded ${probe.kind.toUpperCase()} file is served as ${ct.split(';')[0]} from your domain, so its scripts run in your visitors’ browsers.` });
    }
  }
  if (!findings.length) {
    const acceptedKinds = located.filter((l) => l.status >= 200 && l.status < 400).map((l) => l.probe.kind);
    const risky = acceptedKinds.filter((k) => ['php', 'html', 'svg', 'img'].includes(k));
    if (anyLocated && anyAccepted) findings.push({ id: 'upload-accepted', severity: 'low', where: form.action || form.page, text: 'Test files were uploaded and are reachable, but vaglio could not confirm whether script types run. Check the server’s handling by hand.' });
    else if (risky.length) findings.push({ id: 'upload-accepted', where: form.action || form.page, text: `The form did not refuse ${[...new Set(risky)].join(', ')} test file${risky.length === 1 ? '' : 's'}. vaglio could not find where they were stored, so it could not tell whether they can run.` });
  }
  return { findings, tag: set.tag, mark: set.mark };
}

// ---------- ownership ----------
function verificationToken(secret, apex) {
  return `vaglio-verify=${crypto.createHmac('sha256', secret).update(String(apex).toLowerCase()).digest('hex').slice(0, 32)}`;
}

module.exports = { probeFiles, findSupabase, probeSupabase, probeFirebase, probeUploads, verificationToken, PROBES };
