'use strict';
const { scanTarget } = require('./scan');
const { checkDomain } = require('./tls');
const { scanInstalled } = require('./installed');
const { renderScan, renderDomain, renderExtensions, renderSite, renderBoard } = require('./report');
const { rank, SEVERITIES } = require('./util');
const pkg = require('../package.json');

const HELP = `vaglio ${pkg.version} — free, offline first-pass security check

Usage
  vaglio scan <path>        Check a folder, an unpacked extension, or an archive (.zip .crx .apk .ipa .xpi)
  vaglio extensions         Check every browser extension installed on this computer
  vaglio domain <host>      Check a server from the outside: post-quantum key exchange, TLS, certificate
  vaglio site <address>     Full passive check of a website: pages, headers, cookies, keys in public code,
                            vulnerable libraries, email records, subdomains, TLS and post-quantum
  vaglio serve              Start the web version (http://localhost:8080, or the PORT variable)
  vaglio board [list]       Post-quantum readiness of a list of sites (default: banks, exchanges, wallets, fintech)
  vaglio watch <address>    Scan a site and compare with the last scan; alert on risky changes (for cron/CI)

Options
  --json                    Machine-readable output
  --sarif <file>            (scan) Also write the results as SARIF, for GitHub code scanning
  --fail-on <severity>      Exit with code 1 if anything at this level or worse is found
                            (critical, high, medium, low). For CI.
  --all                     Do not shorten long lists
  --untrusted               (scan) Treat the folder as someone else's code: ignore its .vaglioignore
                            and do not soften findings in test folders. Archives are always untrusted.
  --include-deps            (scan) Also read node_modules and similar folders
  --dir <folder>            (extensions) Look in this folder instead of the browser profiles
  --pages <n>               (site) Pages to read, default 20
  --deep                    (site) Also run the owner checks: files that should be private (.env, .git,
                            database dumps) and database tables anyone can read. Only on sites you own
                            or are allowed to test.
  --upload                  (site) With the owner checks, also upload harmless test files to any upload
                            form and see whether they can run. Only on sites you own.
  --port <n>                (serve) Port to listen on
  --out <file>              (board) Also save the measurements as JSON
  --state <file>            (watch) Where to keep the last scan, to compare against (default .vaglio-watch.json)
  --webhook <url>           (watch) POST the changes to this address when something risky changes
  --telegram <token:chat>   (watch) Send an alert to this Telegram bot and chat
  --no-color                Plain text
  -h, --help   -v, --version

What leaves your machine
  scan and extensions: nothing. They read files and make no network connections.
  domain: a few TLS handshakes to the host you name. No data is sent to it, and nothing to anyone else.
  site: the requests a visitor's browser would make to that site, plus DNS lookups (dns.google),
        certificate logs (crt.sh) and library versions (osv.dev). Nothing else is sent anywhere.
`;

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (['--fail-on', '--dir', '--pages', '--port', '--out', '--sarif', '--state', '--webhook', '--telegram'].includes(a)) args.flags[a.slice(2)] = argv[++i];
    else if (/^--(fail-on|dir|pages|port|out|sarif|state|webhook|telegram)=/.test(a)) {
      const [k, ...v] = a.slice(2).split('=');
      args.flags[k] = v.join('=');
    } else if (a === '-h') args.flags.help = true;
    else if (a === '-v') args.flags.version = true;
    else if (a.startsWith('--')) args.flags[a.slice(2)] = true;
    else args._.push(a);
  }
  return args;
}

function worstAtOrAbove(findings, level) {
  return findings.some((f) => rank(f.severity) <= rank(level));
}

async function main(argv, io = { out: (s) => process.stdout.write(`${s}\n`), err: (s) => process.stderr.write(`${s}\n`) }) {
  const args = parseArgs(argv);
  const f = args.flags;
  if (f.version) {
    io.out(pkg.version);
    return 0;
  }
  // Forgive punctuation picked up when the command is copied out of a sentence ("extensions.").
  const cmd = args._[0] ? args._[0].replace(/[.,;:!]+$/, '') : undefined;
  if (f.help || !cmd) {
    io.out(HELP);
    return cmd || f.help ? 0 : 2;
  }
  const failOn = f['fail-on'];
  if (failOn !== undefined && (failOn === true || !SEVERITIES.includes(failOn))) {
    io.err('--fail-on needs one of: critical, high, medium, low');
    return 2;
  }
  const color = !f['no-color'] && !f.json && !process.env.NO_COLOR && !!process.stdout.isTTY;
  const view = { color, all: !!f.all };

  try {
    if (cmd === 'scan') {
      if (!args._[1]) {
        io.err('Usage: vaglio scan <path>');
        return 2;
      }
      const r = scanTarget(args._[1], { trusted: !f.untrusted, includeDeps: !!f['include-deps'] });
      if (typeof f.sarif === 'string') {
        const fs = require('node:fs');
        const path = require('node:path');
        const abs = path.resolve(args._[1]);
        const dir = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
        const rel = path.relative(process.cwd(), dir);
        fs.writeFileSync(f.sarif, JSON.stringify(require('./sarif').toSarif(r, { uriPrefix: rel.startsWith('..') ? '' : rel }), null, 2));
      }
      io.out(f.json ? JSON.stringify(r, null, 2) : renderScan(r, view));
      return failOn && worstAtOrAbove(r.findings, failOn) ? 1 : 0;
    }
    if (cmd === 'domain') {
      if (!args._[1]) {
        io.err('Usage: vaglio domain <host>');
        return 2;
      }
      const r = await checkDomain(args._[1]);
      io.out(f.json ? JSON.stringify(r, null, 2) : renderDomain(r, view));
      if (!r.reachable) return 2;
      return failOn && worstAtOrAbove(r.findings, failOn) ? 1 : 0;
    }
    if (cmd === 'site') {
      if (!args._[1]) {
        io.err('Usage: vaglio site <address>');
        return 2;
      }
      const { scanSite, ScanError } = require('./web/site');
      const pages = f.pages !== undefined ? Number(f.pages) : 20;
      if (!Number.isInteger(pages) || pages < 1 || pages > 200) {
        io.err('--pages needs a number from 1 to 200');
        return 2;
      }
      const quiet = f.json || !process.stderr.isTTY;
      let r;
      try {
        if (f.deep && !quiet) process.stderr.write('Owner checks are on: use --deep only on sites you own or are allowed to test.\n');
        r = await scanSite(args._[1], {
          maxPages: pages,
          deep: !!f.deep || !!f.upload,
          uploadTest: !!f.upload,
          onProgress: (e) => {
            if (!quiet && e.state !== 'start') process.stderr.write(`  ${e.state === 'done' ? '✓' : '–'} ${e.step}${e.note ? ` (${e.note})` : ''}\n`);
          },
        });
      } catch (e) {
        if (e instanceof ScanError) {
          io.err(`vaglio: ${e.message}`);
          return 2;
        }
        throw e;
      }
      io.out(f.json ? JSON.stringify(r, null, 2) : renderSite(r, view));
      return failOn && worstAtOrAbove(r.findings, failOn) ? 1 : 0;
    }
    if (cmd === 'board') {
      const fs = require('node:fs');
      const { parseList, runBoard, DEFAULT_LIST } = require('./board');
      const list = parseList(fs.readFileSync(args._[1] || DEFAULT_LIST, 'utf8'));
      if (!list.length) {
        io.err('The list has no sites. One per line: category | name | domain');
        return 2;
      }
      const quiet = f.json || !process.stderr.isTTY;
      const b = await runBoard(list, { onResult: (e, i, n) => !quiet && process.stderr.write(`  ${i + 1}/${n} ${e.host}\n`) });
      if (typeof f.out === 'string') fs.writeFileSync(f.out, JSON.stringify(b, null, 2));
      io.out(f.json ? JSON.stringify(b, null, 2) : renderBoard(b, view));
      return 0;
    }
    if (cmd === 'watch') {
      if (!args._[1]) {
        io.err('Usage: vaglio watch <address> [--state file] [--webhook url] [--telegram token:chat]');
        return 2;
      }
      const fsw = require('node:fs');
      const { scanSite, ScanError } = require('./web/site');
      const { fingerprint, diff, notify } = require('./web/monitor');
      const stateFile = typeof f.state === 'string' ? f.state : '.vaglio-watch.json';
      let prev = null;
      try {
        prev = JSON.parse(fsw.readFileSync(stateFile, 'utf8'));
      } catch {
        /* first run */
      }
      let r;
      try {
        r = await scanSite(args._[1], { maxPages: f.pages !== undefined ? Number(f.pages) : 20 });
      } catch (e) {
        if (e instanceof ScanError) {
          io.err(`vaglio: ${e.message}`);
          return 2;
        }
        throw e;
      }
      const next = fingerprint(r);
      const result = diff(prev, next);
      try {
        fsw.writeFileSync(stateFile, JSON.stringify(next, null, 2));
      } catch (e) {
        io.err(`vaglio: could not save the watch state to ${stateFile} (${e.message})`);
      }
      const channels = {};
      if (typeof f.webhook === 'string') channels.webhook = f.webhook;
      if (typeof f.telegram === 'string') {
        const ci = f.telegram.indexOf(':');
        const li = f.telegram.lastIndexOf(':');
        if (ci > 0) channels.telegram = { token: f.telegram.slice(0, li), chat: f.telegram.slice(li + 1) };
      }
      let delivery = { sent: [] };
      if (result.alert && (channels.webhook || channels.telegram)) delivery = await notify(r.host, r, result, channels);
      if (f.json) io.out(JSON.stringify({ fingerprint: next, ...result, delivered: delivery.sent }, null, 2));
      else {
        io.out(`${r.host}: grade ${r.grade} (${r.score}/100).`);
        if (!result.changes.length) io.out('No change since the last scan.');
        for (const c of result.changes) io.out(`  ${c.level === 'high' ? '⚠' : c.level === 'good' ? '✓' : '·'} ${c.text}`);
        if (delivery.sent.length) io.out(`Alert sent: ${delivery.sent.join(', ')}.`);
      }
      return result.alert ? 1 : 0;
    }
    if (cmd === 'serve') {
      const { startServer } = require('./web/server');
      const port = f.port !== undefined ? Number(f.port) : undefined;
      const { port: actual } = await startServer({ port });
      io.out(`vaglio web is running on http://localhost:${actual}`);
      return new Promise(() => {});
    }
    if (cmd === 'extensions') {
      const r = scanInstalled({ dir: typeof f.dir === 'string' ? f.dir : undefined });
      io.out(f.json ? JSON.stringify(r, null, 2) : renderExtensions(r, view));
      if (!failOn) return 0;
      return r.extensions.some((e) => e.counts && SEVERITIES.some((s) => rank(s) <= rank(failOn) && e.counts[s])) ? 1 : 0;
    }
    io.err(`Unknown command "${cmd}".\n`);
    io.out(HELP);
    return 2;
  } catch (e) {
    io.err(`vaglio: ${e.message}`);
    return 2;
  }
}

module.exports = { main, parseArgs };
