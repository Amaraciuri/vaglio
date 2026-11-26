'use strict';
// Who does this code talk to? Collects every hard-coded server address.

const URL_RE = /\b(https?|wss?):\/\/([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::\d{2,5})?(?=[\/"'`\s?#)\\<>,;]|$)/g;

// Hosts that show up in almost every project as documentation or schema links, not as traffic.
const NOISE = [
  /(^|\.)w3\.org$/, /(^|\.)example\.(com|org|net)$/, /(^|\.)github\.com$/, /(^|\.)githubusercontent\.com$/,
  /(^|\.)npmjs\.(com|org)$/, /(^|\.)mozilla\.org$/, /(^|\.)reactjs\.org$/, /(^|\.)react\.dev$/, /(^|\.)fb\.me$/,
  /(^|\.)apache\.org$/, /(^|\.)opensource\.org$/, /(^|\.)creativecommons\.org$/, /(^|\.)json-schema\.org$/,
  /(^|\.)schema\.org$/, /(^|\.)purl\.org$/, /(^|\.)xml\.org$/, /(^|\.)adobe\.com$/, /(^|\.)wikipedia\.org$/,
  /(^|\.)stackoverflow\.com$/, /(^|\.)nodejs\.org$/, /(^|\.)jquery\.com$/, /(^|\.)webkit\.org$/, /(^|\.)whatwg\.org$/,
  /(^|\.)ietf\.org$/, /(^|\.)openxmlformats\.org$/, /(^|\.)android\.com$/, /(^|\.)apple\.com$/, /(^|\.)chromium\.org$/,
  /(^|\.)developer\.chrome\.com$/, /(^|\.)mths\.be$/, /(^|\.)feross\.org$/, /(^|\.)bit\.ly$/, /(^|\.)git\.io$/,
];
const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|.*\.local|.*\.test|.*\.internal)$/i;
const { docContext } = require('../util');
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

// A web address written straight into a network call: the short list worth reading first.
const U = '((?:https?|wss?):\\/\\/[^"\'`\\s]{3,300})';
const DIRECT = new RegExp(
  [
    `(?:\\b(?:fetch|sendBeacon)|\\baxios(?:\\s*\\.\\s*\\w+)?|\\$\\.(?:ajax|post|get)|\\b(?:http|client|api|dio)\\.(?:get|post|put|patch))\\s*\\(\\s*["'\`]${U}`,
    `new\\s+(?:WebSocket|EventSource)\\s*\\(\\s*["'\`]${U}`,
    `\\.open\\s*\\(\\s*["'\`][A-Za-z]{3,7}["'\`]\\s*,\\s*["'\`]${U}`,
  ].join('|'),
  'g',
);

function directCalls(file, state) {
  if (file.binary) return;
  state.direct = state.direct || new Map();
  DIRECT.lastIndex = 0;
  let m;
  while ((m = DIRECT.exec(file.text))) {
    const raw = m[1] || m[2] || m[3];
    // Keep host and path. Query strings can carry keys, so they are never copied into the report.
    const noQuery = raw.split(/[?#]/)[0].replace(/\$\{[^}]*\}/g, '{…}');
    const host = (/^[a-z]+:\/\/([^/:]+)/i.exec(noQuery) || [])[1];
    if (!host || LOCAL.test(host)) continue;
    const url = noQuery + (raw.length > raw.split(/[?#]/)[0].length ? '?…' : '');
    const d = state.direct.get(url) || { url, host: host.toLowerCase(), refs: 0, files: new Set() };
    d.refs++;
    d.files.add(file.path);
    state.direct.set(url, d);
  }
}

function endpoints(file, add, hosts, state = {}) {
  directCalls(file, state);
  URL_RE.lastIndex = 0;
  let m;
  const plain = new Map();
  while ((m = URL_RE.exec(file.text))) {
    const scheme = m[1].toLowerCase();
    const host = m[2].toLowerCase();
    if (!host.includes('.') && host !== 'localhost') continue;
    if (NOISE.some((re) => re.test(host))) continue;
    if (LOCAL.test(host)) continue;
    const h = hosts.get(host) || { host, refs: 0, files: new Set(), insecure: false, ip: IPV4.test(host) };
    h.refs++;
    if (h.files.size < 50) h.files.add(file.path);
    // Links in comments and docs are references, not traffic.
    if ((scheme === 'http' || scheme === 'ws') && (file.binary || !docContext(file, m.index))) {
      h.insecure = true;
      if (!h.flagged && !plain.has(host)) plain.set(host, m);
    }
    hosts.set(host, h);
  }
  if (file.binary) return;
  let n = 0;
  for (const [host, hit] of plain) {
    // The full list is in the servers table; a handful of findings is enough to make the point.
    if (n++ >= 3 || (state.plain || 0) >= 8) break;
    state.plain = (state.plain || 0) + 1;
    hosts.get(host).flagged = true;
    add({
      id: 'unencrypted-endpoint',
      category: 'network',
      severity: 'low',
      title: `Unencrypted connection to ${host}`,
      offset: hit.index,
      length: hit[0].length,
      detail: 'Traffic to this address is not encrypted, so anyone on the network path can read or change it.',
      fix: 'Use https:// (or wss://).',
    });
  }
}

module.exports = { endpoints };
