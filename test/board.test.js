'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { parseList, runBoard, summarize, DEFAULT_LIST } = require('../src/board');
const { renderBoard } = require('../src/report');
const { startServer } = require('../src/web/server');

const ok = (pq, extra = {}) => ({ reachable: true, trusted: true, postQuantum: { tested: true, hybridKeyExchange: pq, groups: pq ? ['X25519MLKEM768'] : [] }, protocols: { tls13: true, tls12: true, legacy: false }, certificate: { keyType: 'ec', issuer: 'Test CA' }, ...extra });

test('board list format', () => {
  const l = parseList('# comment\nBanks | Test Bank | bank.example\nOnly Name | site.example\nplain.example\nnot a domain\n');
  assert.deepEqual(l, [
    { category: 'Banks', name: 'Test Bank', domain: 'bank.example' },
    { category: 'Sites', name: 'Only Name', domain: 'site.example' },
    { category: 'Sites', name: 'plain.example', domain: 'plain.example' },
  ]);
  const shipped = parseList(fs.readFileSync(DEFAULT_LIST, 'utf8'));
  assert.ok(shipped.length >= 50);
  assert.equal(new Set(shipped.map((e) => e.domain)).size, shipped.length, 'no duplicate sites');
});

test('board run: www fallback, unreachable sites, summary and text', async () => {
  const tried = [];
  const check = async (host) => {
    tried.push(host);
    if (host === 'a.example') return { reachable: false, error: 'ECONNREFUSED' };
    if (host === 'www.a.example') return ok(true);
    if (host.endsWith('c.example')) return { reachable: false, error: 'timeout' };
    return ok(false, { protocols: { tls13: false, tls12: true, legacy: 'TLSv1.1' } });
  };
  const b = await runBoard(parseList('X | A | a.example\nX | B | b.example\nY | C | c.example'), { check, concurrency: 2 });
  assert.deepEqual(b.entries.map((e) => [e.host, e.reachable, e.pq ?? null]), [['www.a.example', true, true], ['b.example', true, false], ['www.c.example', false, null]]);
  assert.deepEqual(summarize(b), {
    total: 3, reachable: 2, pq: 1, tls13: 1, legacy: 1,
    categories: [{ category: 'X', total: 2, reachable: 2, pq: 1 }, { category: 'Y', total: 1, reachable: 0, pq: 0 }],
  });
  const text = renderBoard(b, { color: false });
  assert.match(text, /1 of 2 sites offer post-quantum key exchange\. 1 still accept TLS 1\.0 or 1\.1\./);
  assert.match(text, /not reachable \(timeout\)/);
});

test('the web app serves the board snapshot', async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-board-'));
  const { server, app, port } = await startServer({ port: 0, host: '127.0.0.1', dataDir, log: () => {}, env: { VAGLIO_BOARD_REFRESH_HOURS: '0' } });
  t.after(() => { server.close(); app.close(); fs.rmSync(dataDir, { recursive: true, force: true }); });
  const get = (p) => new Promise((resolve) => http.get(`http://127.0.0.1:${port}${p}`, (res) => { let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode, body: s })); }));
  const api = await get('/api/board');
  assert.equal(api.status, 200);
  const b = JSON.parse(api.body);
  assert.equal(b.kind, 'board');
  assert.ok(b.entries.length >= 50);
  assert.equal((await get('/board')).status, 200);
  // Fresh measurements replace the snapshot.
  fs.writeFileSync(path.join(dataDir, 'board.json'), JSON.stringify({ ...b, measuredAt: '2030-01-01T00:00:00.000Z' }));
  assert.equal(JSON.parse((await get('/api/board')).body).measuredAt, '2030-01-01T00:00:00.000Z');
});
