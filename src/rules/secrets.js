'use strict';
// Keys, seed phrases and credentials left in code or shipped inside an app.
const crypto = require('node:crypto');
const path = require('node:path');
const WORDS = require('../bip39-words');
const { maskSecret, docContext } = require('../util');

const INDEX = new Map(WORDS.map((w, i) => [w, i]));
const VALID_LENGTHS = [24, 21, 18, 15, 12];

// Seed phrases that are published in documentation and test tools: real format, zero secrecy.
const PUBLIC_TEST_PHRASES = new Set([
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
  'test test test test test test test test test test test junk',
  'legal winner thank year wave sausage worth useful legal winner thank yellow',
  // Defaults of common developer tools and the test suites of popular wallets.
  'myth like bonus scare over problem client lizard pioneer submit female collect',
  'candy maple cake sugar pudding cream honey rich smooth crumble sweet treat',
  'spread raise short crane omit tent fringe mandate neglect detail suspect cradle',
  'phrase upgrade clock rough situate wedding elder clever doctor stamp excess tent',
]);

// Names that mark a value as test data shipped with the code (E2E_SRP, GANACHE_PRIVATE_KEY, KNOWN_PRIVATE_KEYS, mockSeed...).
const TEST_DATA_NAME = /(?<![A-Za-z])(?:E2E|e2e|FIXTURES?|[Ff]ixtures?|GANACHE|[Gg]anache|HARDHAT|[Hh]ardhat|ANVIL|[Aa]nvil|MOCK|[Mm]ock|DUMMY|[Dd]ummy|KNOWN|TEST|[Tt]est|EXAMPLE|[Ee]xample|SAMPLE|[Ss]ample)(?![a-z])/;
const looksLikeTestData = (file, offset) => TEST_DATA_NAME.test(file.text.slice(Math.max(0, offset - 240), offset));
const TWO_DOWN = { critical: 'medium', high: 'low', medium: 'low', low: 'low' };

// Public curve constants and the self-test calls of elliptic-curve libraries: 64 hex characters, never secrets.
const PUBLIC_CONSTANTS = new Set([
  '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
  '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
  '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
]);
const SELF_TEST_CALL = /\b(?:isPrivate|privateAdd|privateSub|privateNegate|privateMul|isPoint|pointFromScalar|pointAddScalar|pointMultiply)\s*\(/;

function bip39ChecksumOk(words) {
  const bits = words.map((w) => INDEX.get(w).toString(2).padStart(11, '0')).join('');
  const entLen = (bits.length * 32) / 33;
  const bytes = Buffer.from(bits.slice(0, entLen).match(/.{8}/g).map((b) => parseInt(b, 2)));
  const hash = crypto.createHash('sha256').update(bytes).digest();
  let hbits = '';
  for (const b of hash) hbits += b.toString(2).padStart(8, '0');
  return hbits.slice(0, bits.length - entLen) === bits.slice(entLen);
}

const WORD_RUN = /(?<![a-z])(?:[a-z]{3,8}[ \t\r\n]+){11,}[a-z]{3,8}(?![a-z])/g;

function findSeedPhrases(file, add) {
  WORD_RUN.lastIndex = 0;
  let m;
  while ((m = WORD_RUN.exec(file.text))) {
    // Split the run into stretches made only of BIP39 words, remembering where each starts.
    const tokens = [];
    const re = /[a-z]+/g;
    let t;
    while ((t = re.exec(m[0]))) tokens.push({ w: t[0], at: m.index + t.index });
    let i = 0;
    while (i < tokens.length) {
      if (!INDEX.has(tokens[i].w)) {
        i++;
        continue;
      }
      let j = i;
      while (j < tokens.length && INDEX.has(tokens[j].w)) j++;
      const run = tokens.slice(i, j);
      i = j;
      // 12-24 words is a phrase. Much longer is a bundled word list, not a secret.
      if (run.length < 12 || run.length > 30) continue;
      let hit = null;
      for (const len of VALID_LENGTHS) {
        for (let s = 0; s + len <= run.length && !hit; s++) {
          const slice = run.slice(s, s + len);
          if (bip39ChecksumOk(slice.map((x) => x.w))) hit = slice;
        }
        if (hit) break;
      }
      const used = hit || run;
      const phrase = used.map((x) => x.w).join(' ');
      const start = used[0].at;
      const end = used[used.length - 1].at + used[used.length - 1].w.length;
      const mask = () => `${used[0].w} … [${used.length - 1} more words redacted]`;
      if (PUBLIC_TEST_PHRASES.has(phrase)) {
        add({
          id: 'seed-phrase-public-test',
          severity: 'low',
          secret: phrase,
          title: 'Well-known public test seed phrase',
          offset: start,
          length: end - start,
          mask,
          detail: 'This phrase is published in docs and test tools. Harmless in tests, never usable for real funds.',
          fix: 'Make sure no real wallet or deployment uses it.',
        });
      } else if (hit) {
        const doc = docContext(file, start);
        const testData = !doc && looksLikeTestData(file, start);
        add({
          id: 'seed-phrase',
          softened: testData ? 'named like test data' : undefined,
          severity: doc || testData ? 'medium' : 'critical',
          title: doc ? `Valid ${hit.length}-word seed phrase in documentation or a comment` : `Valid ${hit.length}-word seed phrase in plain text`,
          offset: start,
          length: end - start,
          mask,
          secret: phrase,
          detail: doc
            ? 'The words pass the BIP39 checksum, so this is a working wallet seed. In documentation it is usually an example nobody funds.'
            : 'The words pass the BIP39 checksum, so this is a working wallet seed. Anyone who can read this file can take the funds.',
          fix: doc
            ? 'If it is only an example, nothing to do. If it was ever a real wallet, treat that wallet as compromised.'
            : 'Treat the wallet as compromised: move the funds to a new wallet, then remove the phrase from the code and its history.',
        });
      } else if (new Set(run.map((x) => x.w)).size >= 8 && !/\.(css|scss|sass|less|styl)$/i.test(file.path)) {
        // Without a valid checksum, repeated words (CSS grid areas, filler text) are not a phrase.
        add({
          id: 'seed-phrase-like',
          severity: docContext(file, start) ? 'low' : 'medium',
          secret: phrase,
          title: `${run.length} seed-phrase words in a row`,
          offset: start,
          length: end - start,
          mask,
          detail: 'Every word belongs to the seed-phrase word list, but the checksum does not validate. Could be a partial or altered phrase.',
          fix: 'Check by hand. If it is or was a real phrase, treat the wallet as compromised.',
        });
      }
    }
  }
}

const PEM = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g;
const HEX64 = /(?<![0-9a-fA-Fx])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])/g;
const KEY_CONTEXT = /priv|secret|signer|mnemonic|seed|wallet[_-]?key|(?<![a-z])pk(?![a-z])|p_key|deployer|owner[_-]?key|account[_-]?key|\bWallet\s*\(\s*["'`]?$|\baccounts?\s*[:=]\s*\[[^\]]*$/i;
const NOT_KEY_CONTEXT = /hash|txid|tx_?id|digest|checksum|sha256|keccak|topic|bytecode|merkle|root|salt|nonce|commit|integrity/i;

const TOKENS = [
  { id: 'aws-access-key', title: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', title: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g },
  { id: 'stripe-live-key', title: 'Stripe live secret key', re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g },
  { id: 'slack-token', title: 'Slack token', re: /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g },
  {
    id: 'google-api-key',
    title: 'Google API key',
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    severity: 'low',
    detail: 'Keys of this kind are often public by design (web and mobile app configuration), but an unrestricted one can be abused at your cost.',
    fix: 'Check in the Google Cloud console that the key is restricted to your app and to the APIs it needs.',
  },
];

const GENERIC = /\b(api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|password|passwd)\b["']?\s*[:=]\s*["'`]([^"'`\s]{12,120})["'`]/gi;
const PLACEHOLDER = /^(your|my|xxx+|changeme|example|test|dummy|placeholder|sample|todo|none|null|undefined|<|\$\{|\{\{|process\.env|env\.)|(.)\2{7,}|^\*+$/i;

const URL_SECRET = /[?&]([A-Za-z_]*(?:key|token|secret|passwd|password)[A-Za-z_]*)=([A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/gi;

const KEY_FILE = /^(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|p12|pfx|jks|keystore)$/i;
const SEED_FILE = /^(mnemonic|seed|seed[-_]?phrase|passphrase|private[-_]?key|recovery[-_]?phrase)[\w.-]*\.(txt|json|md|csv)$/i;

function secrets(file, add) {
  const base = path.basename(file.path.split('!/').pop());

  if (SEED_FILE.test(base)) {
    add({
      id: 'seed-file',
      severity: 'high',
      title: `File named like a wallet secret (${base})`,
      offset: 0,
      length: 0,
      noSnippet: true,
      detail: 'A file with this name usually holds a seed phrase or private key in plain text.',
      fix: 'Move it to a password manager or offline storage, and remove it from the project and its history.',
    });
  } else if (KEY_FILE.test(base) && !file.binary) {
    add({
      id: 'key-file',
      severity: 'medium',
      title: `Key file in the project (${base})`,
      offset: 0,
      length: 0,
      noSnippet: true,
      detail: 'Private key material should not travel with the code.',
      fix: 'Keep keys in a secret manager and load them at runtime.',
    });
  } else if (/^\.env(\.(local|prod|production|staging))?$/i.test(base)) {
    add({
      id: 'env-file',
      severity: 'medium',
      title: `Environment file in the project (${base})`,
      offset: 0,
      length: 0,
      noSnippet: true,
      detail: 'Environment files usually hold live credentials.',
      fix: 'Add it to .gitignore, rotate anything inside that was ever committed or shared.',
    });
  }

  let m;
  PEM.lastIndex = 0;
  while ((m = PEM.exec(file.text))) {
    const bodyStart = m.index + m[0].length;
    const endMark = file.text.indexOf('-----END', bodyStart);
    const bodyEnd = endMark > 0 && endMark - bodyStart < 20000 ? endMark : Math.min(file.text.length, bodyStart + 4000);
    add({
      id: 'pem-private-key',
      severity: docContext(file, m.index) ? 'medium' : 'critical',
      title: docContext(file, m.index) ? 'Private key block in documentation or a comment' : 'Private key block in plain text',
      secret: file.text.slice(bodyStart, bodyEnd).replace(/\s+/g, ''),
      offset: m.index,
      length: m[0].length,
      after: 30,
      redact: [bodyStart, bodyEnd, ' [key body redacted] '],
      detail: 'A full private key is stored in this file.',
      fix: 'Revoke and replace the key, then remove it from the code and its history.',
    });
  }

  const tokenSpans = [];
  for (const t of TOKENS) {
    t.re.lastIndex = 0;
    while ((m = t.re.exec(file.text))) {
      tokenSpans.push([m.index, m.index + m[0].length]);
      add({
        id: t.id,
        severity: t.severity || 'high',
        secret: m[0],
        title: `${t.title} in plain text`,
        offset: m.index,
        length: m[0].length,
        mask: maskSecret,
        detail: t.detail || 'A service credential is stored in this file.',
        fix: t.fix || 'Revoke it at the provider, then load the new one from a secret manager.',
      });
    }
  }


  if (!file.binary) {
    HEX64.lastIndex = 0;
    while ((m = HEX64.exec(file.text))) {
      // Long runs of f or 0 are curve constants and masks, not random keys.
      if (/^(?:0x)?(?:f{10,}|0{10,})|f{16,}|0{16,}/i.test(m[0])) continue;
      // Only the statement the value belongs to counts as context.
      let context = file.text.slice(Math.max(0, m.index - 90), m.index);
      const cut = Math.max(context.lastIndexOf(';'), context.lastIndexOf('\n'), context.lastIndexOf('{'), context.lastIndexOf('}'));
      context = context.slice(cut + 1);
      if (!KEY_CONTEXT.test(context) || NOT_KEY_CONTEXT.test(context)) continue;
      if (PUBLIC_CONSTANTS.has(m[0].replace(/^0x/, '').toLowerCase()) || SELF_TEST_CALL.test(context)) continue;
      const doc = docContext(file, m.index);
      const testData = !doc && looksLikeTestData(file, m.index);
      add({
        id: 'hex-private-key',
        softened: testData ? 'named like test data' : undefined,
        severity: doc || testData ? 'low' : 'high',
        title: doc ? 'Example private key in documentation or a comment' : 'Possible raw private key (64 hex characters)',
        offset: m.index,
        length: m[0].length,
        mask: maskSecret,
        secret: m[0].replace(/^0x/, '').toLowerCase(),
        detail: doc
          ? 'A 256-bit value presented as a private key. In documentation it is usually an example nobody funds.'
          : 'A 256-bit value assigned to something named like a key or secret. That is the exact shape of a blockchain private key.',
        fix: doc
          ? 'If it was ever a real key, treat it as compromised.'
          : 'If it is a real key, treat it as compromised: move funds, rotate the key, load it from a secret manager.',
      });
    }

    GENERIC.lastIndex = 0;
    while ((m = GENERIC.exec(file.text))) {
      // Skip placeholders and values that are code glued to a string, not a literal secret.
      if (PLACEHOLDER.test(m[2]) || /^[+)&?.]|[(){};]|\+$/.test(m[2])) continue;
      // `"…a very common password":"x"` is a sentence ending in the word, not a setting called password.
      const afterName = file.text[m.index + m[1].length];
      const beforeName = file.text[m.index - 1] || '';
      if (/["']/.test(afterName) && !/["']/.test(beforeName)) continue;
      const valueAt = m.index + m[0].lastIndexOf(m[2]);
      if (tokenSpans.some(([a, b]) => valueAt < b && valueAt + m[2].length > a)) continue;
      add({
        id: 'hardcoded-credential',
        severity: docContext(file, m.index) ? 'low' : 'medium',
        secret: m[2],
        title: `Hardcoded ${m[1].toLowerCase().replace(/[_-]/g, ' ')}`,
        offset: valueAt,
        length: m[2].length,
        mask: maskSecret,
        detail: 'A credential is written directly in the code.',
        fix: 'Rotate it and load it from the environment or a secret manager.',
      });
    }
  }

  URL_SECRET.lastIndex = 0;
  while ((m = URL_SECRET.exec(file.text))) {
    if (PLACEHOLDER.test(m[2]) || !/\d/.test(m[2])) continue;
    const valueAt = m.index + m[0].length - m[2].length;
    if (tokenSpans.some(([a, b]) => valueAt < b && valueAt + m[2].length > a)) continue;
    add({
      id: 'credential-in-url',
      severity: docContext(file, m.index) ? 'low' : 'medium',
      title: `Key written inside a web address (${m[1]})`,
      offset: valueAt,
      length: m[2].length,
      mask: maskSecret,
      secret: m[2],
      detail: 'Anyone who reads this code can copy the key and use the service as you. Keys in addresses also end up in logs and browser history.',
      fix: 'Replace the key at the provider. If the call must come from an app or extension, route it through your own server that holds the key.',
    });
  }

  findSeedPhrases(file, add);
}

module.exports = { secrets, bip39ChecksumOk, TWO_DOWN };
