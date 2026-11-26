'use strict';
const { scanTarget } = require('./scan');
const { checkDomain } = require('./tls');
const { scanInstalled } = require('./installed');
const { renderScan, renderDomain, renderExtensions } = require('./report');
const { rank, SEVERITIES } = require('./util');
const pkg = require('../package.json');

const HELP = `vaglio ${pkg.version} — free, offline first-pass security check

Usage
  vaglio scan <path>        Check a folder, an unpacked extension, or an archive (.zip .crx .apk .ipa .xpi)
  vaglio extensions         Check every browser extension installed on this computer
  vaglio domain <host>      Check a server from the outside: post-quantum key exchange, TLS, certificate

Options
  --json                    Machine-readable output
  --fail-on <severity>      Exit with code 1 if anything at this level or worse is found
                            (critical, high, medium, low). For CI.
  --all                     Do not shorten long lists
  --untrusted               (scan) Treat the folder as someone else's code: ignore its .vaglioignore
                            and do not soften findings in test folders. Archives are always untrusted.
  --include-deps            (scan) Also read node_modules and similar folders
  --dir <folder>            (extensions) Look in this folder instead of the browser profiles
  --no-color                Plain text
  -h, --help   -v, --version

What leaves your machine
  scan and extensions: nothing. They read files and make no network connections.
  domain: a few TLS handshakes to the host you name. No data is sent to it, and nothing to anyone else.
`;

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--fail-on' || a === '--dir') args.flags[a.slice(2)] = argv[++i];
    else if (a.startsWith('--fail-on=') || a.startsWith('--dir=')) {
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
