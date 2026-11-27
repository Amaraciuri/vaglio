'use strict';
// Looks at a server from the outside, the same way any browser does: a few TLS handshakes, no data sent.
// Checks whether it accepts the hybrid post-quantum key exchange, which TLS versions it speaks,
// and what kind of key its certificate uses.
const tls = require('node:tls');
const net = require('node:net');

const PQ_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];

function localSupport(group) {
  try {
    tls.createSecureContext({ ecdhCurve: group });
    return true;
  } catch {
    return false;
  }
}

function handshake(host, port, opts, timeoutMs) {
  return new Promise((resolve) => {
    let done = false;
    let socket;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        /* already closed */
      }
      resolve(r);
    };
    const timer = setTimeout(() => finish({ ok: false, error: 'timeout' }), timeoutMs);
    try {
      socket = tls.connect(
        { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, ...opts },
        () => {
          const key = socket.getEphemeralKeyInfo() || {};
          finish({
            ok: true,
            protocol: socket.getProtocol(),
            cipher: (socket.getCipher() || {}).name || null,
            authorized: socket.authorized,
            authError: socket.authorizationError ? String(socket.authorizationError) : null,
            group: key.name || null,
            cert: socket.getPeerX509Certificate ? socket.getPeerX509Certificate() : null,
          });
        },
      );
      socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
    } catch (e) {
      finish({ ok: false, error: e.code || e.message });
    }
  });
}

function parseTarget(input) {
  let s = String(input).trim().replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '');
  let port = 443;
  const m = /^(.*):(\d{1,5})$/.exec(s);
  if (m && !s.includes(']')) {
    s = m[1];
    port = Number(m[2]);
  }
  if (!/^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(s) || port < 1 || port > 65535) {
    throw new Error(`not a valid host name: ${input}`);
  }
  return { host: s.toLowerCase(), port };
}

function describeCert(cert) {
  if (!cert) return null;
  let keyType = 'unknown';
  let keySize = null;
  let curve = null;
  try {
    const k = cert.publicKey;
    keyType = k.asymmetricKeyType || 'unknown';
    const d = k.asymmetricKeyDetails || {};
    keySize = d.modulusLength || null;
    curve = d.namedCurve || null;
  } catch {
    /* key type this Node version cannot parse */
  }
  const validTo = new Date(cert.validTo);
  const cn = /CN=([^\n,]+)/.exec(cert.subject || '');
  const issuer = /O=([^\n,]+)/.exec(cert.issuer || '') || /CN=([^\n,]+)/.exec(cert.issuer || '');
  return {
    subject: cn ? cn[1] : null,
    issuer: issuer ? issuer[1] : null,
    keyType,
    keySize,
    curve,
    validTo: Number.isNaN(validTo.getTime()) ? null : validTo.toISOString().slice(0, 10),
    daysLeft: Number.isNaN(validTo.getTime()) ? null : Math.floor((validTo.getTime() - Date.now()) / 86400000),
    postQuantumKey: /ml-dsa|slh-dsa|dilithium|sphincs/i.test(keyType),
  };
}

async function checkDomain(input, opts = {}) {
  const { host, port } = parseTarget(input);
  const timeout = opts.timeoutMs || 8000;
  const extra = { ...(opts.ca ? { ca: opts.ca } : {}), ...(opts.lookup ? { lookup: opts.lookup } : {}) };
  const started = Date.now();
  const result = { tool: 'vaglio', schema: 1, kind: 'domain', target: `${host}${port === 443 ? '' : `:${port}`}`, host, port, findings: [] };
  const add = (severity, title, detail, fix) => result.findings.push({ id: `tls-${result.findings.length + 1}`, category: 'tls', severity, title, detail, fix });

  const base = await handshake(host, port, extra, timeout);
  if (!base.ok) {
    return { ...result, reachable: false, error: base.error, grade: null, ms: Date.now() - started };
  }
  result.reachable = true;
  result.negotiated = { protocol: base.protocol, cipher: base.cipher, group: base.group };
  result.certificate = describeCert(base.cert);
  result.trusted = base.authorized;

  const tls13 = base.protocol === 'TLSv1.3' ? true : (await handshake(host, port, { ...extra, minVersion: 'TLSv1.3' }, timeout)).ok;
  const tls12 = (await handshake(host, port, { ...extra, maxVersion: 'TLSv1.2' }, timeout)).ok;
  // TLS 1.0 and 1.1 are retired. OpenSSL refuses them unless the security level is lowered for the test.
  let legacy = null;
  if (opts.testLegacy) {
    const r = await handshake(host, port, { ...extra, minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }, timeout);
    legacy = r.ok ? r.protocol : false;
  }
  result.protocols = { tls13, tls12, legacy };

  const groups = [];
  const testable = PQ_GROUPS.filter(localSupport);
  for (const g of testable) {
    const r = await handshake(host, port, { ...extra, ecdhCurve: g, minVersion: 'TLSv1.3' }, timeout);
    groups.push({ group: g, accepted: r.ok, error: r.ok ? null : r.error });
  }
  const accepted = groups.filter((g) => g.accepted).map((g) => g.group);
  const dropped = groups.length > 0 && !accepted.length && groups.every((g) => g.error === 'timeout' || g.error === 'ECONNRESET');
  result.postQuantum = { tested: testable.length > 0, hybridKeyExchange: accepted.length > 0, groups: accepted, connectionDropped: dropped };

  if (!base.authorized) {
    add('critical', `Certificate is not trusted (${base.authError || 'unknown reason'})`, 'Browsers will warn or refuse to connect, and nobody can tell the real server from an impostor.', 'Install a valid certificate for this host name.');
  } else if (result.certificate && result.certificate.daysLeft !== null && result.certificate.daysLeft < 15) {
    add('medium', `Certificate expires in ${result.certificate.daysLeft} days`, 'Once it expires, clients stop connecting.', 'Renew it, and automate renewal.');
  }
  if (result.certificate && result.certificate.keyType === 'rsa' && result.certificate.keySize && result.certificate.keySize < 2048) {
    add('high', `Certificate uses a ${result.certificate.keySize}-bit RSA key`, 'Keys this short are within reach of ordinary computers.', 'Reissue with RSA 3072+ or an elliptic-curve key.');
  }
  if (!tls13) {
    add('medium', 'TLS 1.3 is not supported', 'TLS 1.3 is required for the post-quantum key exchange and removes older weak options.', 'Enable TLS 1.3 on the server or the proxy in front of it.');
  }
  if (!result.postQuantum.tested) {
    add('info', 'Post-quantum key exchange could not be tested from this machine', `This Node.js is built with OpenSSL ${process.versions.openssl}, which lacks ML-KEM.`, 'Run vaglio with a Node.js release that bundles OpenSSL 3.5 or newer.');
  } else if (!accepted.length) {
    add(
      'medium',
      dropped ? 'Post-quantum key exchange failed: the connection was dropped' : 'No post-quantum key exchange',
      dropped
        ? 'The server or a device in front of it dropped the larger post-quantum handshake instead of answering it. Clients that offer it may fail to connect.'
        : 'The session keys are agreed with classical cryptography only. Traffic recorded today could be decrypted later, once that cryptography is broken.',
      'Enable the hybrid group X25519MLKEM768 on whatever terminates TLS (it needs a TLS library with ML-KEM, such as OpenSSL 3.5 or newer), or serve the site through a CDN or proxy that already negotiates it.',
    );
  }
  if (result.certificate && !result.certificate.postQuantumKey) {
    add('info', `Certificate key is classical (${result.certificate.keyType.toUpperCase()}${result.certificate.keySize ? ` ${result.certificate.keySize}` : result.certificate.curve ? ` ${result.certificate.curve}` : ''})`, 'Certificates prove identity at connection time, so they cannot be attacked retroactively. The key exchange is the urgent part; certificates come next.', 'Nothing to do yet beyond keeping renewal automated, so switching later is easy.');
  }
  if (tls12) {
    add('info', 'TLS 1.2 is still accepted', 'Normal for compatibility with older clients. Connections made over TLS 1.2 get no post-quantum protection.', 'Plan to retire it once your clients allow.');
  }

  if (!base.authorized) result.grade = 'F';
  else if (!tls13) result.grade = 'C';
  else if (accepted.length) result.grade = 'A';
  else result.grade = 'B';
  result.ms = Date.now() - started;
  return result;
}

module.exports = { checkDomain, parseTarget, PQ_GROUPS, localSupport };
