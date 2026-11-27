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

// ---------- ownership ----------
function verificationToken(secret, apex) {
  return `vaglio-verify=${crypto.createHmac('sha256', secret).update(String(apex).toLowerCase()).digest('hex').slice(0, 32)}`;
}

module.exports = { probeFiles, findSupabase, probeSupabase, probeFirebase, verificationToken, PROBES };
