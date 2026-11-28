'use strict';
// Outbound HTTP for the site scanner. Every connection goes through checks that keep a public
// scanner from being turned against private networks (SSRF): only http/https, only ports 80/443,
// and never an address that is private, loopback, link-local or otherwise reserved. The check runs
// inside the DNS lookup the socket actually uses, so a name cannot resolve one way when checked and
// another way when connected.
const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns');
const net = require('node:net');
const zlib = require('node:zlib');

const USER_AGENT = 'Mozilla/5.0 (compatible; vaglio/0.2; +https://github.com/Amaraciuri/vaglio)';

function v4ToInt(ip) {
  return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
}
const V4_BLOCKS = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
].map(([a, bits]) => [v4ToInt(a), bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0]);

function isBlockedV4(ip) {
  const n = v4ToInt(ip);
  return V4_BLOCKS.some(([base, mask]) => (n & mask) >>> 0 === base);
}

function expandV6(ip) {
  let s = ip.toLowerCase().split('%')[0];
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const n = v4ToInt(v4[1]);
    s = s.slice(0, -v4[1].length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined && tail ? tail.split(':') : [];
  const fill = tail !== undefined ? new Array(8 - h.length - t.length).fill('0') : [];
  return [...h, ...fill, ...t].map((x) => parseInt(x || '0', 16));
}

function isBlockedV6(ip) {
  const g = expandV6(ip);
  if (g.length !== 8 || g.some((x) => Number.isNaN(x))) return true;
  const embeddedV4 = () => `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
  if (g.every((x) => x === 0)) return true; // ::
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isBlockedV4(embeddedV4()); // ::ffff:a.b.c.d
  if (g.slice(0, 6).every((x) => x === 0)) return true; // ::a.b.c.d (deprecated)
  if (g[0] === 0x64 && g[1] === 0xff9b) return isBlockedV4(embeddedV4()); // NAT64
  if ((g[0] & 0xfe00) === 0xfc00) return true; // unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard
  if (g[0] === 0x2002) return isBlockedV4(`${g[1] >> 8}.${g[1] & 255}.${g[2] >> 8}.${g[2] & 255}`); // 6to4
  return false;
}

function isBlockedAddress(ip) {
  const v = net.isIP(ip);
  if (v === 4) return isBlockedV4(ip);
  if (v === 6) return isBlockedV6(ip);
  return true;
}

class BlockedError extends Error {
  constructor(message) {
    super(message);
    this.code = 'EBLOCKED';
  }
}

// policy: { allowPrivate, anyPort, allowHosts } — all off in production. Tests use them to reach local servers;
// allowHosts exempts only the exact names listed, so a test can still prove that every other hop is checked.
const exempt = (policy, host) => Array.isArray(policy.allowHosts) && policy.allowHosts.includes(String(host).toLowerCase());

function makeLookup(policy = {}) {
  return function safeLookup(hostname, options, callback) {
    if (typeof options === 'function') {
      callback = options;
      options = {};
    }
    dns.lookup(hostname, { all: true, family: options.family || 0, hints: options.hints }, (err, addrs) => {
      if (err) return callback(err);
      if (!policy.allowPrivate && !exempt(policy, hostname)) {
        const bad = addrs.find((a) => isBlockedAddress(a.address));
        if (bad) return callback(new BlockedError(`${hostname} resolves to a private or reserved address`));
      }
      if (options.all) return callback(null, addrs);
      return callback(null, addrs[0].address, addrs[0].family);
    });
  };
}

function checkUrl(u, policy = {}) {
  let url;
  try {
    url = new URL(u);
  } catch {
    throw new BlockedError('not a valid address');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new BlockedError('only http and https addresses can be scanned');
  if (url.username || url.password) throw new BlockedError('addresses with a user name or password are not scanned');
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!policy.anyPort && port !== 80 && port !== 443) throw new BlockedError('only the standard web ports (80 and 443) are scanned');
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (exempt(policy, host)) return url;
  if (net.isIP(host) && !policy.allowPrivate && isBlockedAddress(host)) throw new BlockedError('private or reserved addresses are not scanned');
  if (!policy.allowPrivate && /^(localhost|.*\.localhost|.*\.local|.*\.internal|.*\.lan|.*\.home\.arpa)\.?$/i.test(host)) {
    throw new BlockedError('local network names are not scanned');
  }
  return url;
}

function lowerHeaders(raw) {
  const out = {};
  const setCookie = [];
  for (let i = 0; i < raw.length; i += 2) {
    const k = raw[i].toLowerCase();
    const v = raw[i + 1];
    if (k === 'set-cookie') setCookie.push(v);
    else if (out[k] === undefined) out[k] = v;
    else out[k] += `, ${v}`;
  }
  return { headers: out, setCookie };
}

/**
 * One request, no redirects followed. Resolves with { url, status, headers, setCookie, body, truncated, tls }.
 * Never rejects for HTTP status codes; rejects for network errors, blocked targets and timeouts.
 */
function request(u, opts = {}) {
  const policy = opts.policy || {};
  let url;
  try {
    url = checkUrl(u, policy);
  } catch (e) {
    return Promise.reject(e);
  }
  const maxBytes = opts.maxBytes ?? 2 * 1024 * 1024;
  const timeoutMs = opts.timeoutMs ?? 12000;
  const mod = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(v);
    };
    const req = mod.request(
      url,
      {
        method: opts.method || 'GET',
        agent: opts.agent,
        lookup: makeLookup(policy),
        rejectUnauthorized: false,
        servername: net.isIP(url.hostname) ? undefined : url.hostname,
        headers: {
          'user-agent': USER_AGENT,
          accept: opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'accept-encoding': 'gzip, deflate, br',
          'accept-language': 'en;q=0.9,*;q=0.5',
          ...(opts.body ? { 'content-length': Buffer.byteLength(opts.body) } : {}),
          ...(opts.headers || {}),
        },
      },
      (res) => {
        const { headers, setCookie } = lowerHeaders(res.rawHeaders);
        const tlsInfo = res.socket && res.socket.encrypted ? { authorized: res.socket.authorized, error: res.socket.authorizationError || null } : null;
        const base = { url: url.href, status: res.statusCode, headers, setCookie, tls: tlsInfo };
        if (opts.method === 'HEAD' || opts.noBody) {
          res.resume();
          return done(resolve, { ...base, body: Buffer.alloc(0), truncated: false });
        }
        const enc = (headers['content-encoding'] || '').trim().toLowerCase();
        let stream = res;
        if (enc === 'gzip' || enc === 'x-gzip') stream = res.pipe(zlib.createGunzip());
        else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
        else if (enc === 'br') stream = res.pipe(zlib.createBrotliDecompress());
        const chunks = [];
        let size = 0;
        let truncated = false;
        stream.on('data', (c) => {
          if (truncated) return;
          size += c.length;
          if (size > maxBytes) {
            truncated = true;
            chunks.push(c.subarray(0, c.length - (size - maxBytes)));
            req.destroy();
            return done(resolve, { ...base, body: Buffer.concat(chunks), truncated: true });
          }
          chunks.push(c);
        });
        stream.on('end', () => done(resolve, { ...base, body: Buffer.concat(chunks), truncated }));
        stream.on('error', (e) => {
          if (truncated) return;
          done(resolve, { ...base, body: Buffer.concat(chunks), truncated: true, decodeError: e.code || e.message });
        });
        res.on('error', () => {});
      },
    );
    const timer = setTimeout(() => {
      req.destroy();
      const e = new Error('timed out');
      e.code = 'ETIMEDOUT';
      done(reject, e);
    }, timeoutMs);
    req.on('error', (e) => done(reject, e));
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

// Follows up to maxRedirects, re-checking every hop. Returns the final response plus the chain.
async function fetchFollow(u, opts = {}) {
  const chain = [];
  let current = u;
  for (let i = 0; i <= (opts.maxRedirects ?? 5); i++) {
    const res = await request(current, opts);
    chain.push({ url: res.url, status: res.status, location: res.headers.location || null });
    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      current = new URL(res.headers.location, res.url).href;
      continue;
    }
    return { ...res, chain };
  }
  const e = new Error('too many redirects');
  e.code = 'EREDIRECTS';
  throw e;
}

function makeAgents() {
  return {
    http: new http.Agent({ keepAlive: true, maxSockets: 4 }),
    https: new https.Agent({ keepAlive: true, maxSockets: 4 }),
  };
}

// Calls to fixed, trusted public services (DNS over HTTPS, certificate logs, vulnerability data, threat
// lists). Follows a few https redirects (RDAP bootstrap servers send you to the registry).
function getRaw(u, opts = {}, hops = 0) {
  return new Promise((resolve, reject) => {
    const url = new URL(u);
    if (url.protocol !== 'https:') return reject(new Error('only https'));
    const body = opts.body === undefined ? null : typeof opts.body === 'string' || Buffer.isBuffer(opts.body) ? opts.body : JSON.stringify(opts.body);
    const req = https.request(
      url,
      {
        method: opts.method || (body ? 'POST' : 'GET'),
        headers: {
          'user-agent': USER_AGENT,
          accept: opts.accept || 'application/json, application/dns-json',
          ...(body && !opts.form ? { 'content-type': 'application/json' } : {}),
          ...(opts.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
          ...(opts.headers || {}),
        },
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && hops < 3 && !body) {
          res.resume();
          clearTimeout(timer);
          return getRaw(new URL(res.headers.location, url).href, opts, hops + 1).then(resolve, reject);
        }
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size > (opts.maxBytes ?? 8 * 1024 * 1024)) req.destroy(new Error('response too large'));
          else chunks.push(c);
        });
        res.on('end', () => {
          clearTimeout(timer);
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode < 200 || res.statusCode >= 300) {
            const e = new Error(`HTTP ${res.statusCode}`);
            e.status = res.statusCode;
            e.body = text.slice(0, 500);
            return reject(e);
          }
          resolve(text);
        });
      },
    );
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })), opts.timeoutMs ?? 15000);
    req.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    if (body) req.write(body);
    req.end();
  });
}

async function getJson(u, opts = {}) {
  const text = await getRaw(u, opts);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('invalid JSON');
  }
}

const getText = (u, opts = {}) => getRaw(u, { accept: 'text/plain, application/json, */*', ...opts });

module.exports = { request, fetchFollow, makeAgents, makeLookup, checkUrl, isBlockedAddress, getJson, getText, getRaw, BlockedError, USER_AGENT };
