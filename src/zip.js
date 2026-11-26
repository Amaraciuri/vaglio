'use strict';
// Minimal in-memory ZIP reader (stored + deflate), enough for .zip, .crx, .apk, .ipa, .xpi.
// Nothing is ever written to disk, so archive paths cannot escape anywhere.
const zlib = require('node:zlib');

const LIMITS = {
  entry: 25 * 1024 * 1024, // largest single file we will inflate
  total: 400 * 1024 * 1024, // total inflated bytes per archive
  count: 30000, // entries per archive
};

// A .crx is a ZIP with a signed header in front of it.
function stripCrx(buf) {
  if (buf.length > 16 && buf.toString('latin1', 0, 4) === 'Cr24') {
    const version = buf.readUInt32LE(4);
    if (version === 3) return buf.subarray(12 + buf.readUInt32LE(8));
    if (version === 2) return buf.subarray(16 + buf.readUInt32LE(8) + buf.readUInt32LE(12));
  }
  return buf;
}

function isArchive(buf) {
  if (!buf || buf.length < 30) return false;
  return buf.readUInt32LE(0) === 0x04034b50 || buf.toString('latin1', 0, 4) === 'Cr24';
}

function readZip(input, limits = LIMITS) {
  const buf = stripCrx(input);
  const entries = [];
  const skipped = [];

  let eocd = -1;
  const stop = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= stop; i--) {
    if (buf[i] === 0x50 && buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a readable zip archive');

  const total = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  let outBytes = 0;

  for (let n = 0; n < total; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28);
    const elen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    const lho = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    p += 46 + nlen + elen + clen;

    if (name.endsWith('/')) continue;
    if (n >= limits.count) {
      skipped.push({ path: name, reason: 'too many entries in archive' });
      continue;
    }
    if (usize > limits.entry) {
      skipped.push({ path: name, reason: 'file too large' });
      continue;
    }
    if (outBytes + usize > limits.total) {
      skipped.push({ path: name, reason: 'archive size limit reached' });
      continue;
    }
    if (lho + 30 > buf.length || buf.readUInt32LE(lho) !== 0x04034b50) {
      skipped.push({ path: name, reason: 'damaged entry' });
      continue;
    }
    const start = lho + 30 + buf.readUInt16LE(lho + 26) + buf.readUInt16LE(lho + 28);
    const raw = buf.subarray(start, start + csize);
    let data;
    try {
      if (method === 0) data = raw;
      else if (method === 8) data = zlib.inflateRawSync(raw, { maxOutputLength: limits.entry });
      else {
        skipped.push({ path: name, reason: `unsupported compression method ${method}` });
        continue;
      }
    } catch {
      skipped.push({ path: name, reason: 'could not decompress' });
      continue;
    }
    outBytes += data.length;
    entries.push({ path: name, buf: data });
  }
  return { entries, skipped };
}

module.exports = { readZip, isArchive, stripCrx };
