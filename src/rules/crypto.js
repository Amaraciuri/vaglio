'use strict';
// Cryptography inventory: which algorithms the code refers to, grouped by how they hold up.
//  - quantum-vulnerable: fine today, breakable by a large quantum computer (or a maths shortcut for the same problems)
//  - post-quantum: the new standardised families
//  - broken / weak: already unsafe with ordinary computers

const ALGOS = [
  {
    id: 'RSA',
    status: 'quantum-vulnerable',
    re: /\bRSA(?:-OAEP|-PSS|SSA-PKCS1-v1_5)?\b|generateKeyPair(?:Sync)?\(\s*['"]rsa|rsa\.generate_private_key|crypto\/rsa|KeyPairGenerator\.getInstance\(\s*"RSA|RSA_generate_key/g,
  },
  {
    id: 'Elliptic curves (ECDSA / ECDH)',
    status: 'quantum-vulnerable',
    re: /\b(?:ECDSA|ECDH|secp256k1|secp256r1|secp384r1|prime256v1|P-256|P-384|P-521)\b|crypto\/ecdsa|crypto\/elliptic|require\(\s*['"]elliptic['"]\s*\)/g,
  },
  { id: 'Ed25519 / X25519', status: 'quantum-vulnerable', re: /\b(?:ed25519|x25519|curve25519)\b/gi },
  { id: 'Diffie-Hellman', status: 'quantum-vulnerable', re: /\b(?:createDiffieHellman|DiffieHellman|diffie-hellman)\b/gi },
  {
    id: 'ML-KEM (Kyber)',
    status: 'post-quantum',
    re: /\b(?:ML-?KEM(?:-?(?:512|768|1024))?|Kyber(?:512|768|1024)?|X25519MLKEM768|X25519Kyber768)\b/gi,
  },
  { id: 'ML-DSA (Dilithium)', status: 'post-quantum', re: /\b(?:ML-?DSA(?:-?(?:44|65|87))?|Dilithium[235]?)\b/gi },
  { id: 'SLH-DSA (SPHINCS+)', status: 'post-quantum', re: /\b(?:SLH-?DSA|SPHINCS\+?)/gi },
  {
    id: 'MD5',
    status: 'broken',
    re: /createHash\(\s*['"]md5['"]\s*\)|\bMD5\s*\(|hashlib\.md5|MessageDigest\.getInstance\(\s*"MD5"|\bmd5\.(?:Sum|New)\b/gi,
    fix: 'Use SHA-256 or better. Never use MD5 for signatures, passwords or integrity.',
  },
  {
    id: 'SHA-1',
    status: 'weak',
    re: /createHash\(\s*['"]sha-?1['"]\s*\)|hashlib\.sha1|MessageDigest\.getInstance\(\s*"SHA-?1"|\bsha1\.(?:Sum|New)\b/gi,
    fix: 'Use SHA-256 or better for anything security related.',
  },
  {
    id: 'DES / 3DES / RC4',
    status: 'broken',
    re: /\b(?:des-ede3?(?:-cbc)?|des-cbc|TripleDES|arcfour)\b|['"]rc4['"]|Cipher\.getInstance\(\s*"(?:DES|DESede|RC4)/gi,
    fix: 'Replace with AES-256-GCM or ChaCha20-Poly1305.',
  },
  {
    id: 'ECB mode',
    status: 'weak',
    re: /\baes-(?:128|192|256)-ecb\b|AES\/ECB|MODE_ECB/gi,
    fix: 'Use an authenticated mode such as AES-GCM.',
  },
];

function cryptoInventory(file, add, inventory) {
  if (file.binary) return;
  for (const a of ALGOS) {
    a.re.lastIndex = 0;
    let m;
    let first = null;
    let count = 0;
    while ((m = a.re.exec(file.text))) {
      count++;
      if (!first) first = m;
    }
    if (!count) continue;
    const entry = inventory.get(a.id) || { id: a.id, status: a.status, refs: 0, files: [] };
    entry.refs += count;
    if (entry.files.length < 5) entry.files.push(`${file.path}:${file.lineAt(first.index)}`);
    entry.fileCount = (entry.fileCount || 0) + 1;
    inventory.set(a.id, entry);

    if (a.status === 'broken' || a.status === 'weak') {
      add({
        id: `weak-crypto-${a.id.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        category: 'crypto',
        severity: a.status === 'broken' ? 'medium' : 'low',
        title: `${a.id} in use${count > 1 ? ` (${count}×)` : ''}`,
        offset: first.index,
        length: first[0].length,
        detail: `${a.id} is ${a.status === 'broken' ? 'broken' : 'considered weak'} with today's ordinary computers, no quantum needed.`,
        fix: a.fix,
      });
    }
  }
}

module.exports = { cryptoInventory, ALGOS };
