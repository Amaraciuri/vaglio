'use strict';
// Browser extension checks: what the extension is allowed to do, and whether it can load code from outside.
const path = require('node:path');

const BROAD_HOST = /^(<all_urls>|\*:\/\/\*\/\*?|https?:\/\/\*\/\*?|\*:\/\/\*\.?\*?\/\*?)$/;
const HOST_PATTERN = /^(<all_urls>|(\*|https?|wss?|file|ftp):\/\/)/;

const PERMISSIONS = {
  debugger: ['high', 'Can attach a debugger to your tabs: full control over every page, including what you type.'],
  nativeMessaging: ['medium', 'Can talk to programs installed on your computer.'],
  clipboardRead: ['medium', 'Can read whatever you copy, including seed phrases and passwords.'],
  proxy: ['medium', 'Can route your browsing through a server it chooses.'],
  webRequest: ['low', 'Can watch the requests your browser makes.'],
  webRequestBlocking: ['medium', 'Can intercept and change requests before they are sent.'],
  cookies: ['low', 'Can read cookies, which include login sessions, for the sites it has access to.'],
  history: ['low', 'Can read your browsing history.'],
  management: ['low', 'Can see and disable other extensions.'],
  downloads: ['low', 'Can start and read downloads.'],
  desktopCapture: ['medium', 'Can capture the screen.'],
  tabCapture: ['medium', 'Can capture the contents of a tab.'],
};

const EVAL_RE = /\beval\s*\(|\bnew\s+Function\s*\((?!\s*["']return this["']\s*\))/g;
const REMOTE_SCRIPT = /<script[^>]+src\s*=\s*["'](https?:)?\/\/([^"'\/]+)[^"']*["']/gi;

function parseLoose(text) {
  const clean = text.replace(/^﻿/, '');
  try {
    return JSON.parse(clean);
  } catch {
    try {
      return JSON.parse(clean.replace(/^\s*\/\/.*$/gm, ''));
    } catch {
      return null;
    }
  }
}

// Called for every file: remembers what the final pass will need.
function extensionCollect(file, state) {
  if (file.binary) return;
  const inner = file.path;
  const base = path.posix.basename(inner);
  if (base === 'manifest.json') {
    const m = parseLoose(file.text);
    if (m && typeof m === 'object' && m.manifest_version) {
      state.manifests.push({ dir: path.posix.dirname(inner), path: inner, manifest: m });
    }
    return;
  }
  const loc = /(?:^|\/|!\/)_locales\/([^/]+)\/messages\.json$/.exec(inner);
  if (loc) {
    const msgs = parseLoose(file.text);
    if (msgs) state.locales.set(inner, msgs);
    return;
  }
  if (/\.(m?js|cjs|jsx|ts|tsx)$/i.test(inner)) {
    EVAL_RE.lastIndex = 0;
    let n = 0;
    let first = -1;
    let m;
    while ((m = EVAL_RE.exec(file.text))) {
      if (first < 0) first = m.index;
      n++;
    }
    if (n) state.signals.push({ type: 'eval', path: inner, count: n, line: file.lineAt(first) });
  } else if (/\.html?$/i.test(inner)) {
    REMOTE_SCRIPT.lastIndex = 0;
    let m;
    while ((m = REMOTE_SCRIPT.exec(file.text))) {
      state.signals.push({ type: 'remote-script', path: inner, host: m[2], line: file.lineAt(m.index) });
    }
  }
}

function resolveName(entry, state) {
  const m = entry.manifest;
  const raw = typeof m.name === 'string' ? m.name : '(unnamed)';
  const key = /^__MSG_(.+)__$/.exec(raw);
  if (!key) return raw;
  const prefix = entry.dir === '.' ? '' : `${entry.dir}/`;
  for (const locale of [m.default_locale, 'en', 'en_US', 'en_GB'].filter(Boolean)) {
    const msgs = state.locales.get(`${prefix}_locales/${locale}/messages.json`);
    if (!msgs) continue;
    const found = Object.keys(msgs).find((k) => k.toLowerCase() === key[1].toLowerCase());
    if (found && msgs[found] && typeof msgs[found].message === 'string') return msgs[found].message;
  }
  return raw;
}

function extensionFinalize(state, addRaw) {
  const extensions = [];
  // Longest directory first, so nested manifests claim their own files.
  const sorted = [...state.manifests].sort((a, b) => b.dir.length - a.dir.length);
  const owner = (p) => sorted.find((e) => e.dir === '.' || p.startsWith(`${e.dir}/`));

  for (const entry of state.manifests) {
    const m = entry.manifest;
    const name = resolveName(entry, state);
    const strs = (v) => (Array.isArray(v) ? v.filter((s) => typeof s === 'string') : []);
    const perms = [...strs(m.permissions), ...strs(m.optional_permissions)];
    const hosts = [
      ...strs(m.host_permissions),
      ...strs(m.optional_host_permissions),
      ...perms.filter((p) => HOST_PATTERN.test(p)),
    ];
    const scriptMatches = (Array.isArray(m.content_scripts) ? m.content_scripts : []).flatMap((cs) => strs(cs && cs.matches));
    const broadHosts = hosts.some((h) => BROAD_HOST.test(h));
    const broadScripts = scriptMatches.some((h) => BROAD_HOST.test(h));
    const add = (f) => addRaw({ category: 'extension', file: entry.path, line: 1, ...f, title: `${f.title}` });

    if (broadHosts || broadScripts) {
      add({
        id: 'ext-all-sites',
        severity: 'medium',
        title: 'Runs on every website you visit',
        detail: broadScripts
          ? 'Its scripts are injected into all pages, so it can read and change everything on them, including web wallets and banking sites.'
          : 'It has access to all sites, so it can read and change their pages on demand.',
        fix: 'Fine for tools that truly need it (ad blockers, password managers). For anything else, prefer an extension limited to the sites it serves.',
      });
    }
    for (const p of new Set(perms)) {
      const rule = PERMISSIONS[p];
      if (!rule) continue;
      let sev = rule[0];
      if ((p === 'cookies' || p === 'webRequest') && broadHosts) sev = 'medium';
      add({ id: `ext-permission-${p}`, severity: sev, title: `Permission "${p}"`, detail: rule[1], fix: 'Check that the extension has an obvious reason to need this.' });
    }
    if (m.manifest_version === 2) {
      add({
        id: 'ext-manifest-v2',
        severity: 'low',
        title: 'Built on the old extension format (Manifest V2)',
        detail: 'The old format allows looser code-loading rules and is being retired by browsers.',
        fix: 'Look for a maintained version built on Manifest V3.',
      });
    }
    const csp = typeof m.content_security_policy === 'string' ? m.content_security_policy : m.content_security_policy && m.content_security_policy.extension_pages;
    if (typeof csp === 'string') {
      if (/script-src[^;]*https?:\/\//i.test(csp)) {
        add({
          id: 'ext-csp-remote-script',
          severity: 'high',
          title: 'Allows scripts loaded from external servers',
          detail: 'Code fetched at runtime can change after the store review, so what you scanned is not necessarily what runs.',
          fix: 'An extension handling keys or money should ship all its code inside the package.',
        });
      }
      if (/(?<!wasm-)unsafe-eval/i.test(csp)) {
        add({
          id: 'ext-csp-unsafe-eval',
          severity: 'medium',
          title: 'Allows running text as code (unsafe-eval)',
          detail: 'Makes it possible to execute code that is not in the reviewed package.',
          fix: 'Check why it is needed.',
        });
      }
    }
    const ec = m.externally_connectable && strs(m.externally_connectable.matches);
    if (ec && ec.some((h) => BROAD_HOST.test(h) || /^\*:\/\/\*/.test(h))) {
      add({
        id: 'ext-externally-connectable',
        severity: 'medium',
        title: 'Any website can send messages to this extension',
        detail: 'A malicious page can try to drive the extension through its message handlers.',
        fix: 'Limit externally_connectable to the sites that need it.',
      });
    }
    if (typeof m.update_url === 'string' && !/^https:\/\/(clients2\.google\.com|edge\.microsoft\.com)\//.test(m.update_url)) {
      add({
        id: 'ext-custom-update-url',
        severity: 'medium',
        title: 'Updates come from a server other than the official store',
        detail: `Update address: ${m.update_url.slice(0, 80)}`,
        fix: 'Updates outside the store skip its review.',
      });
    }

    const mine = state.signals.filter((s) => owner(s.path) === entry);
    const remote = mine.filter((s) => s.type === 'remote-script');
    for (const r of remote.slice(0, 5)) {
      addRaw({
        category: 'extension',
        id: 'ext-remote-script',
        severity: 'high',
        title: `Page loads a script from ${r.host}`,
        file: r.path,
        line: r.line,
        detail: 'That script is not part of the package and can change at any time.',
        fix: 'An extension handling keys or money should ship all its code inside the package.',
      });
    }
    const evals = mine.filter((s) => s.type === 'eval');
    if (evals.length) {
      const total = evals.reduce((a, s) => a + s.count, 0);
      addRaw({
        category: 'extension',
        id: 'ext-dynamic-code',
        severity: 'low',
        title: `Runs text as code in ${evals.length} file${evals.length > 1 ? 's' : ''} (${total}×)`,
        file: evals[0].path,
        line: evals[0].line,
        detail: 'Often comes from bundled libraries, but it is also how hidden behaviour is switched on.',
        fix: 'Check where the executed text comes from.',
      });
    }

    extensions.push({
      name,
      version: typeof m.version === 'string' ? m.version : '',
      manifestVersion: m.manifest_version,
      dir: entry.dir,
      permissions: [...new Set(perms.filter((p) => !HOST_PATTERN.test(p)))],
      hostAccess: broadHosts || broadScripts ? 'all sites' : [...new Set([...hosts, ...scriptMatches])].slice(0, 8),
    });
  }
  return extensions;
}

module.exports = { extensionCollect, extensionFinalize };
