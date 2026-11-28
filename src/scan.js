'use strict';
// Runs every rule over a target and returns one result object. No network access happens here.
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const { iterFiles } = require('./walk');
const { makeFile, rank, downgrade, TEST_PATH } = require('./util');
const { secrets } = require('./rules/secrets');
const { exfil } = require('./rules/exfil');
const { malware } = require('./rules/malware');
const { cryptoInventory } = require('./rules/crypto');
const { endpoints } = require('./rules/endpoints');
const { extensionCollect, extensionFinalize } = require('./rules/extension');
const WORDS = new Set(require('./bip39-words'));

// Last line of defence so a report never repeats a secret in full.
function sanitize(s) {
  if (!s) return s;
  let out = s.replace(/(?:0x)?[0-9a-fA-F]{64,}/g, (m) => `${m.slice(0, 6)}…[redacted]`);
  out = out.replace(/(?:\b[a-z]{3,8}\b[ ,"']+){5,}\b[a-z]{3,8}\b/g, (m) => {
    const words = m.match(/[a-z]+/g);
    const seedy = words.filter((w) => WORDS.has(w)).length;
    return seedy >= 6 && seedy >= words.length * 0.8 ? `${words[0]} …[seed words redacted]` : m;
  });
  return out;
}

// Grade: F = something critical, D = something high, C = three or more medium, B = one or two, A = none.
// Broad permissions alone say what an extension could do, not that it does anything wrong:
// however many there are, together they weigh as one medium finding.
function gradeOf(counts, findings = []) {
  if (counts.critical) return 'F';
  if (counts.high) return 'D';
  const permissionOnly = findings.filter((f) => f.severity === 'medium' && f.category === 'extension' && !f.softened).length;
  // Findings in test and example folders are listed with that note, but do not move the grade.
  const softened = findings.filter((f) => f.severity === 'medium' && f.softened).length;
  const medium = counts.medium - softened - (permissionOnly ? permissionOnly - 1 : 0);
  if (medium >= 3) return 'C';
  if (medium) return 'B';
  return 'A';
}

// Finds lock and manifest files worth a malware check, up to a small depth. node_modules is skipped
// unless includeDeps. Each list caps the number scanned so a huge monorepo stays quick.
const MANIFEST_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'package.json']);
function findManifests(root, includeDeps, depth = 0, out = []) {
  if (out.length > 400 || depth > 8) return out;
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const full = path.join(root, e.name);
    if (e.isDirectory()) {
      if (e.name === '.git' || (!includeDeps && (e.name === 'node_modules' || e.name === '.yarn'))) continue;
      findManifests(full, includeDeps, depth + 1, out);
    } else if (MANIFEST_NAMES.has(e.name)) {
      try {
        if (fs.statSync(full).size <= 16 * 1024 * 1024) out.push(full);
      } catch {
        /* skip */
      }
    }
    if (out.length > 400) break;
  }
  return out;
}

// Runs rules over one file and returns its findings with excerpts already redacted.
// Each finding keeps a private _key (a hash of the secret) so callers can merge repeats.
function inspectFile(raw, run) {
  const file = makeFile(raw);
  const pending = [];
  const add = (f) => {
    // Register where the secret sits, so that no excerpt of this file can show it.
    if (f.mask && f.length) file.redact(f.offset, f.offset + f.length, f.mask(file.text.slice(f.offset, f.offset + f.length)));
    if (f.redact) file.redact(f.redact[0], f.redact[1], f.redact[2]);
    pending.push(f);
  };
  run(file, add);
  return pending.map((f) => {
    let snippet = null;
    if (!f.noSnippet && !file.binary) {
      const parts = f.parts || [[(f.offset || 0) - (f.before ?? 50), (f.offset || 0) + (f.length || 0) + (f.after ?? 70)]];
      snippet = sanitize(file.snippet(parts));
    }
    return {
      id: f.id,
      category: f.category || 'secrets',
      severity: f.severity,
      title: f.title,
      file: file.path,
      line: file.binary ? null : file.lineAt(f.offset || 0),
      snippet,
      detail: f.detail,
      fix: f.fix,
      softened: f.softened,
      _key: f.secret ? crypto.createHash('sha256').update(`${f.id}:${f.secret}`).digest('hex').slice(0, 20) : null,
    };
  });
}

/**
 * opts.trusted   true when scanning your own code: honours .vaglioignore and softens findings in test folders.
 *                Leave false for anything you did not write (extensions, downloaded apps): the scanned code
 *                must not be able to switch its own findings off.
 * opts.includeDeps  also walk node_modules and similar folders.
 */
function scanTarget(target, opts = {}) {
  const started = Date.now();
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) throw new Error(`path not found: ${target}`);
  // An extension installed from a store carries this file. It is someone else's code whatever the caller says.
  const storeInstalled = fs.existsSync(path.join(abs, '_metadata', 'verified_contents.json'));
  const trusted = !!opts.trusted && fs.statSync(abs).isDirectory() && !storeInstalled;

  const stats = { files: 0, binaries: 0, bytes: 0, ignored: 0, skipped: [] };
  const findings = [];
  const inventory = new Map();
  const hosts = new Map();
  const extState = { manifests: [], locales: new Map(), signals: [] };
  const netState = {};

  for (const raw of iterFiles(abs, stats, { useIgnore: trusted, includeDeps: opts.includeDeps })) {
    stats.files++;
    stats.bytes += raw.size;
    if (raw.binary) stats.binaries++;
    findings.push(
      ...inspectFile(raw, (file, add) => {
        secrets(file, add);
        exfil(file, add);
        malware(file, add);
        cryptoInventory(file, add, inventory);
        endpoints(file, add, hosts, netState);
        extensionCollect(file, extState);
      }),
    );
  }

  // Lock and manifest files are skipped by the walker (large, full of hashes), but a malicious pinned
  // version is exactly the thing to catch, so scan just those, with just the malware rule.
  if (fs.statSync(abs).isDirectory()) {
    for (const file of findManifests(abs, opts.includeDeps)) {
      try {
        const text = fs.readFileSync(file, 'utf8');
        findings.push(...inspectFile({ path: path.relative(abs, file), text, binary: false, size: text.length }, (f, add) => malware(f, add)));
      } catch {
        /* unreadable */
      }
    }
  }

  const extensions = extensionFinalize(extState, (f) => findings.push({ snippet: null, ...f }));

  // Test and example folders are full of throwaway keys and phrases: soften "secret left in code"
  // findings there. Behaviour findings are softened only for code you declare as your own.
  const twoDown = { critical: 'medium', high: 'low', medium: 'low' };
  for (const f of findings) {
    if (f.softened === undefined) delete f.softened;
    if (f.softened || !TEST_PATH.test(f.file)) continue;
    // Malware samples live in test folders too. Soften the behaviour rules there, but never a real
    // malicious package version pinned in a lockfile — that is a fact, wherever the file sits.
    if (f.category === 'secrets' && twoDown[f.severity]) {
      f.severity = twoDown[f.severity];
      f.softened = 'test or example folder';
    } else if (f.category === 'malware' && f.id !== 'malicious-package-version' && f.id !== 'malware-shai-hulud' && twoDown[f.severity]) {
      f.severity = twoDown[f.severity];
      f.softened = 'test or example folder';
    } else if (trusted && f.category !== 'secrets' && f.category !== 'malware' && rank(f.severity) < rank('low')) {
      f.severity = downgrade(f.severity);
      f.softened = 'test or example folder';
    }
  }

  // The same secret copied into several files (builds, type files, docs) is reported once.
  const firstByKey = new Map();
  const merged = [];
  for (const f of [...findings].sort((a, b) => rank(a.severity) - rank(b.severity))) {
    if (f._key && firstByKey.has(f._key)) {
      firstByKey.get(f._key).alsoIn++;
      continue;
    }
    if (f._key) firstByKey.set(f._key, f);
    f.alsoIn = 0;
    merged.push(f);
  }
  findings.length = 0;
  for (const f of merged) {
    delete f._key;
    if (!f.alsoIn) delete f.alsoIn;
    findings.push(f);
  }

  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || a.file.localeCompare(b.file) || (a.line || 0) - (b.line || 0));

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;

  const inv = [...inventory.values()].sort((a, b) => b.refs - a.refs);
  const pq = {
    vulnerable: inv.filter((a) => a.status === 'quantum-vulnerable'),
    postQuantum: inv.filter((a) => a.status === 'post-quantum'),
    weak: inv.filter((a) => a.status === 'broken' || a.status === 'weak'),
  };
  pq.readiness = !pq.vulnerable.length && !pq.postQuantum.length ? 'no public-key cryptography found' : pq.postQuantum.length ? (pq.vulnerable.length ? 'migration started' : 'post-quantum only') : 'not started';

  return {
    tool: 'vaglio',
    schema: 1,
    target,
    kind: 'scan',
    trusted,
    grade: gradeOf(counts, findings),
    counts,
    stats: { ...stats, ms: Date.now() - started },
    findings,
    extensions,
    hosts: [...hosts.values()]
      .map((h) => ({ host: h.host, refs: h.refs, files: h.files.size, insecure: h.insecure, ip: h.ip }))
      .sort((a, b) => b.refs - a.refs),
    directCalls: [...(netState.direct ? netState.direct.values() : [])]
      .map((d) => ({ url: d.url, host: d.host, refs: d.refs, files: d.files.size }))
      .sort((a, b) => b.refs - a.refs || a.url.localeCompare(b.url)),
    crypto: pq,
  };
}

module.exports = { scanTarget, gradeOf, sanitize, inspectFile };
