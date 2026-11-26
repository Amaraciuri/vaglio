'use strict';
// Finds the browser extensions installed on this computer and scans each one.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanTarget } = require('./scan');

function browserRoots() {
  const home = os.homedir();
  if (process.platform === 'darwin') {
    const b = path.join(home, 'Library', 'Application Support');
    return [
      ['Chrome', path.join(b, 'Google', 'Chrome')],
      ['Brave', path.join(b, 'BraveSoftware', 'Brave-Browser')],
      ['Edge', path.join(b, 'Microsoft Edge')],
      ['Chromium', path.join(b, 'Chromium')],
      ['Arc', path.join(b, 'Arc', 'User Data')],
      ['Vivaldi', path.join(b, 'Vivaldi')],
      ['Opera', path.join(b, 'com.operasoftware.Opera')],
    ];
  }
  if (process.platform === 'win32') {
    const b = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [
      ['Chrome', path.join(b, 'Google', 'Chrome', 'User Data')],
      ['Brave', path.join(b, 'BraveSoftware', 'Brave-Browser', 'User Data')],
      ['Edge', path.join(b, 'Microsoft', 'Edge', 'User Data')],
      ['Chromium', path.join(b, 'Chromium', 'User Data')],
      ['Vivaldi', path.join(b, 'Vivaldi', 'User Data')],
    ];
  }
  const b = path.join(home, '.config');
  return [
    ['Chrome', path.join(b, 'google-chrome')],
    ['Brave', path.join(b, 'BraveSoftware', 'Brave-Browser')],
    ['Edge', path.join(b, 'microsoft-edge')],
    ['Chromium', path.join(b, 'chromium')],
    ['Vivaldi', path.join(b, 'vivaldi')],
  ];
}

const dirs = (p) => {
  try {
    return fs.readdirSync(p, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
  } catch {
    return [];
  }
};
const hasManifest = (p) => fs.existsSync(path.join(p, 'manifest.json'));

function versionCompare(a, b) {
  const pa = a.split(/[._]/).map((n) => parseInt(n, 10) || 0);
  const pb = b.split(/[._]/).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

// An "Extensions" folder holds <extension id>/<version>/manifest.json
function fromExtensionsDir(extDir, browser, profile) {
  const out = [];
  for (const id of dirs(extDir)) {
    const base = path.join(extDir, id);
    if (hasManifest(base)) {
      out.push({ browser, profile, id, dir: base });
      continue;
    }
    const versions = dirs(base).filter((v) => hasManifest(path.join(base, v))).sort(versionCompare);
    if (versions.length) out.push({ browser, profile, id, dir: path.join(base, versions[versions.length - 1]) });
  }
  return out;
}

function findInstalled(customDir) {
  if (customDir) {
    const abs = path.resolve(customDir);
    if (hasManifest(abs)) return [{ browser: 'custom', profile: '', id: path.basename(abs), dir: abs }];
    return fromExtensionsDir(abs, 'custom', '');
  }
  const found = [];
  for (const [browser, root] of browserRoots()) {
    const profiles = dirs(root).filter((d) => d === 'Default' || /^Profile \d+$/.test(d));
    if (fs.existsSync(path.join(root, 'Extensions'))) profiles.push('.');
    for (const profile of profiles) {
      found.push(...fromExtensionsDir(path.join(root, profile, 'Extensions'), browser, profile === '.' ? '' : profile));
    }
  }
  return found;
}

function scanInstalled(opts = {}) {
  const started = Date.now();
  const seen = new Set();
  const rows = [];
  for (const ext of findInstalled(opts.dir)) {
    let r;
    try {
      // Never trusted: an extension must not be able to silence its own findings.
      r = scanTarget(ext.dir, { trusted: false });
    } catch (e) {
      rows.push({ ...ext, name: ext.id, version: '', grade: null, error: e.message, counts: {}, top: [] });
      continue;
    }
    const meta = r.extensions.find((e) => e.dir === '.') || r.extensions[0] || {};
    const key = `${ext.id}@${meta.version || path.basename(ext.dir)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push({
      browser: ext.browser,
      profile: ext.profile,
      id: ext.id,
      dir: ext.dir,
      name: meta.name || ext.id,
      version: meta.version || '',
      manifestVersion: meta.manifestVersion || null,
      hostAccess: meta.hostAccess || [],
      grade: r.grade,
      counts: r.counts,
      top: r.findings.filter((f) => f.severity !== 'low' && f.severity !== 'info').slice(0, 4).map((f) => ({ severity: f.severity, title: f.title, file: f.file, line: f.line })),
      hosts: r.hosts.slice(0, 6).map((h) => h.host),
    });
  }
  const order = { F: 0, D: 1, C: 2, B: 3, A: 4 };
  rows.sort((a, b) => (order[a.grade] ?? -1) - (order[b.grade] ?? -1) || a.name.localeCompare(b.name));
  return { tool: 'vaglio', schema: 1, kind: 'extensions', count: rows.length, extensions: rows, ms: Date.now() - started };
}

module.exports = { findInstalled, scanInstalled, browserRoots };
