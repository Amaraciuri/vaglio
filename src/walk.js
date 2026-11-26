'use strict';
// Turns a target (folder, single file, or archive) into a stream of files to inspect.
const fs = require('node:fs');
const path = require('node:path');
const { readZip, isArchive } = require('./zip');

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', '.venv', 'venv', '__pycache__',
  '.next', '.nuxt', '.cache', '.gradle', 'Pods', '.idea', '.turbo',
]);
const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.avif', '.svg', '.icns',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.mov', '.wav', '.ogg', '.webm', '.m4a',
  '.pdf', '.map', '.lock', '.gz', '.tgz', '.7z', '.rar', '.dmg', '.iso',
]);
const SKIP_NAMES = new Set(['package-lock.json', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', '.DS_Store']);
const ARCHIVE_EXT = new Set(['.zip', '.crx', '.apk', '.ipa', '.xpi', '.jar', '.aar', '.aab', '.xapk']);
const MAX_FILE = 25 * 1024 * 1024;

function isBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

// Like the `strings` command: readable runs inside a compiled file (app bytecode, native libs).
function extractStrings(buf, min = 5) {
  const out = [];
  let start = -1;
  for (let i = 0; i <= buf.length; i++) {
    const c = i < buf.length ? buf[i] : 0;
    if (c >= 0x20 && c < 0x7f) {
      if (start < 0) start = i;
    } else {
      if (start >= 0 && i - start >= min) out.push(buf.toString('latin1', start, i));
      start = -1;
    }
  }
  return out.join('\n');
}

function globToRegex(glob) {
  const esc = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\u0000/g, '.*');
  return new RegExp(`^${esc.replace(/\/$/, '')}(?:/.*)?$`);
}

function loadIgnore(root) {
  try {
    const lines = fs.readFileSync(path.join(root, '.vaglioignore'), 'utf8').split(/\r?\n/);
    return lines
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
      .map((l) => globToRegex(l.replace(/^\.?\//, '')));
  } catch {
    return [];
  }
}

/**
 * Yields { path, text, binary, size, inArchive } for every inspectable file.
 * opts.useIgnore: honour a .vaglioignore in the scan root (only sensible for your own code).
 */
function* iterFiles(target, stats, opts = {}) {
  const abs = path.resolve(target);
  const st = fs.statSync(abs);
  const isDir = st.isDirectory();
  const root = isDir ? abs : path.dirname(abs);
  const ignore = opts.useIgnore && isDir ? loadIgnore(root) : [];

  function* emit(rel, buf, depth) {
    const ext = path.extname(rel).toLowerCase();
    const base = path.basename(rel);
    if (SKIP_EXT.has(ext) || SKIP_NAMES.has(base)) return;
    const looksArchive = ARCHIVE_EXT.has(ext) || (depth === 0 && !isDir);
    if (looksArchive && depth < 2 && isArchive(buf)) {
      let z;
      try {
        z = readZip(buf);
      } catch (e) {
        stats.skipped.push({ path: rel, reason: e.message });
        return;
      }
      for (const s of z.skipped) stats.skipped.push({ path: `${rel}!/${s.path}`, reason: s.reason });
      for (const e of z.entries) yield* emit(`${rel}!/${e.path}`, e.buf, depth + 1);
      return;
    }
    if (buf.length === 0) return;
    const binary = isBinary(buf);
    yield {
      path: rel,
      binary,
      text: binary ? extractStrings(buf) : buf.toString('utf8'),
      size: buf.length,
      inArchive: depth > 0,
    };
  }

  function* readOne(full, rel) {
    let s;
    try {
      s = fs.statSync(full);
    } catch {
      return;
    }
    if (!s.isFile()) return;
    if (s.size > MAX_FILE && !ARCHIVE_EXT.has(path.extname(rel).toLowerCase())) {
      stats.skipped.push({ path: rel, reason: 'file too large' });
      return;
    }
    if (s.size > 600 * 1024 * 1024) {
      stats.skipped.push({ path: rel, reason: 'archive too large' });
      return;
    }
    let buf;
    try {
      buf = fs.readFileSync(full);
    } catch (e) {
      stats.skipped.push({ path: rel, reason: `cannot read (${e.code || 'error'})` });
      return;
    }
    yield* emit(rel, buf, 0);
  }

  if (!isDir) {
    yield* readOne(abs, path.basename(abs));
    return;
  }

  const stack = [''];
  while (stack.length) {
    const relDir = stack.pop();
    let items;
    try {
      items = fs.readdirSync(path.join(root, relDir), { withFileTypes: true });
    } catch {
      continue;
    }
    items.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const it of items) {
      const rel = relDir ? `${relDir}/${it.name}` : it.name;
      if (ignore.some((re) => re.test(rel))) {
        stats.ignored++;
        continue;
      }
      if (it.isSymbolicLink()) continue;
      if (it.isDirectory()) {
        if (!SKIP_DIRS.has(it.name) || opts.includeDeps) stack.push(rel);
      } else if (it.isFile()) {
        yield* readOne(path.join(root, rel), rel);
      }
    }
  }
}

module.exports = { iterFiles, extractStrings, isBinary };
