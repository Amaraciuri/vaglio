'use strict';
// Human-readable terminal output. JSON output is just the raw result object.

function palette(enabled) {
  const c = (code) => (s) => (enabled ? `\u001b[${code}m${s}\u001b[0m` : String(s));
  return { bold: c('1'), dim: c('2'), red: c('31'), green: c('32'), yellow: c('33'), blue: c('34'), magenta: c('35'), cyan: c('36') };
}

const SECTION_TITLES = {
  secrets: 'Keys, seed phrases and credentials',
  'key-exfiltration': 'Wallet secrets leaving the device',
  extension: 'Browser extension permissions',
  network: 'Network',
  crypto: 'Weak cryptography',
  tls: 'Findings',
};
const SECTION_ORDER = ['secrets', 'key-exfiltration', 'extension', 'network', 'crypto', 'tls'];

function sevLabel(p, sev) {
  const label = sev.toUpperCase().padEnd(8);
  if (sev === 'critical') return p.bold(p.red(label));
  if (sev === 'high') return p.red(label);
  if (sev === 'medium') return p.yellow(label);
  if (sev === 'low') return p.cyan(label);
  return p.dim(label);
}

function gradeLabel(p, g) {
  if (!g) return p.dim('—');
  const s = p.bold(` ${g} `);
  if (g === 'A') return p.green(s);
  if (g === 'B') return p.cyan(s);
  if (g === 'C') return p.yellow(s);
  return p.red(s);
}

function countsLine(counts) {
  const parts = [];
  for (const k of ['critical', 'high', 'medium', 'low']) if (counts[k]) parts.push(`${counts[k]} ${k}`);
  return parts.length ? parts.join(' · ') : 'nothing found';
}

function printFindings(out, p, findings, opts) {
  const max = opts.maxFindings ?? 40;
  const shown = opts.all ? findings : findings.filter((f) => f.severity !== 'info' || opts.showInfo);
  let printed = 0;
  for (const cat of SECTION_ORDER) {
    const list = shown.filter((f) => f.category === cat);
    if (!list.length) continue;
    out.push('', p.bold(`── ${SECTION_TITLES[cat]} `.padEnd(64, '─')));
    for (const f of list) {
      if (printed >= max) break;
      printed++;
      out.push(`  ${sevLabel(p, f.severity)} ${p.bold(f.title)}${f.softened ? p.dim(`  (${f.softened})`) : ''}${f.alsoIn ? p.dim(`  (same value in ${f.alsoIn} more place${f.alsoIn > 1 ? 's' : ''})`) : ''}`);
      if (f.file) out.push(`           ${p.blue(f.file + (f.line ? `:${f.line}` : ''))}`);
      if (f.snippet) out.push(`           ${p.dim(f.snippet)}`);
      if (f.detail) out.push(`           ${f.detail}`);
      if (f.fix) out.push(`           ${p.green('→')} ${f.fix}`);
    }
  }
  if (shown.length > printed) out.push('', p.dim(`  … ${shown.length - printed} more. Use --all or --json to see everything.`));
}

function renderScan(r, opts = {}) {
  const p = palette(opts.color);
  const out = [];
  out.push(p.bold(`vaglio · scan of ${r.target}`));
  const s = r.stats;
  out.push(p.dim(`${s.files} file${s.files === 1 ? '' : 's'} read${s.binaries ? ` (${s.binaries} compiled, checked by their readable text)` : ''} in ${(s.ms / 1000).toFixed(1)}s${s.ignored ? ` · ${s.ignored} paths skipped by .vaglioignore` : ''}${s.skipped.length ? ` · ${s.skipped.length} could not be read` : ''}`));
  if (!r.trusted) out.push(p.dim("Scanned as someone else's code: its own ignore file and test folders get no special treatment."));
  out.push('', `Grade ${gradeLabel(p, r.grade)}  ${countsLine(r.counts)}`);

  for (const e of r.extensions) {
    out.push('', `${p.bold('Extension:')} ${e.name}${e.version ? ` ${e.version}` : ''} ${p.dim(`(Manifest V${e.manifestVersion})`)}`);
    out.push(`  Site access: ${Array.isArray(e.hostAccess) ? (e.hostAccess.length ? e.hostAccess.join(', ') : 'none declared') : e.hostAccess}`);
    if (e.permissions.length) out.push(`  Permissions: ${e.permissions.join(', ')}`);
  }

  printFindings(out, p, r.findings, opts);

  if (r.directCalls && r.directCalls.length) {
    out.push('', p.bold('── Addresses this code calls directly '.padEnd(64, '─')));
    for (const d of r.directCalls.slice(0, opts.all ? Infinity : 25)) {
      out.push(`  ${d.url} ${p.dim(`· ${d.refs}×`)}`);
    }
    if (!opts.all && r.directCalls.length > 25) out.push(p.dim(`  … ${r.directCalls.length - 25} more`));
    out.push(p.dim('  Written straight into a network call. Addresses built at run time are not in this list.'));
  }

  if (r.hosts.length) {
    out.push('', p.bold(`── Servers this code refers to (${r.hosts.length}) `.padEnd(64, '─')));
    for (const h of r.hosts.slice(0, opts.all ? Infinity : 15)) {
      out.push(`  ${h.host}${h.insecure ? p.yellow('  (unencrypted)') : ''}${h.ip ? p.yellow('  (raw IP address)') : ''} ${p.dim(`· ${h.refs} reference${h.refs > 1 ? 's' : ''} in ${h.files} file${h.files > 1 ? 's' : ''}`)}`);
    }
    if (!opts.all && r.hosts.length > 15) out.push(p.dim(`  … ${r.hosts.length - 15} more. Use --all for the full list.`));
  }

  const c = r.crypto;
  if (c.vulnerable.length || c.postQuantum.length || c.weak.length) {
    out.push('', p.bold('── Cryptography inventory (post-quantum readiness) '.padEnd(64, '─')));
    const row = (a) => `${a.id} ${p.dim(`· ${a.refs} reference${a.refs > 1 ? 's' : ''} in ${a.fileCount} file${a.fileCount > 1 ? 's' : ''}, first at ${a.files[0]}`)}`;
    if (c.vulnerable.length) {
      out.push(`  ${p.yellow('To migrate one day')} (safe today, not against quantum computers):`);
      for (const a of c.vulnerable) out.push(`    ${row(a)}`);
    }
    if (c.postQuantum.length) {
      out.push(`  ${p.green('Post-quantum already present')}:`);
      for (const a of c.postQuantum) out.push(`    ${row(a)}`);
    }
    if (c.weak.length) {
      out.push(`  ${p.red('Weak today')}:`);
      for (const a of c.weak) out.push(`    ${row(a)}`);
    }
    out.push(`  Readiness: ${c.readiness}`);
  }

  out.push('', p.dim('vaglio is a first screening based on fixed rules, not an audit. It points to places a person should look at.'));
  out.push(p.dim('A clean result does not prove the code is safe, and a finding does not prove it is not.'));
  return out.join('\n');
}

function renderDomain(r, opts = {}) {
  const p = palette(opts.color);
  const out = [];
  out.push(p.bold(`vaglio · ${r.target}`));
  if (!r.reachable) {
    out.push('', `Could not connect (${r.error}). Nothing was tested.`);
    return out.join('\n');
  }
  out.push('', `Grade ${gradeLabel(p, r.grade)}`);
  const pq = r.postQuantum;
  const yes = p.green('yes');
  const no = p.yellow('no');
  out.push('');
  out.push(`  Post-quantum key exchange  ${!pq.tested ? p.dim('not tested') : pq.hybridKeyExchange ? `${yes}  ${p.dim(pq.groups.join(', '))}` : no}`);
  out.push(`  TLS 1.3                    ${r.protocols.tls13 ? yes : no}`);
  out.push(`  TLS 1.2 still accepted     ${r.protocols.tls12 ? 'yes' : 'no'}`);
  out.push(`  Negotiated by default      ${r.negotiated.protocol}${r.negotiated.group ? `, ${r.negotiated.group}` : ''}${r.negotiated.cipher ? `, ${r.negotiated.cipher}` : ''}`);
  const c = r.certificate;
  if (c) {
    out.push(`  Certificate                ${c.keyType.toUpperCase()}${c.keySize ? ` ${c.keySize}-bit` : c.curve ? ` ${c.curve}` : ''}, issued by ${c.issuer || 'unknown'}, valid until ${c.validTo || 'unknown'}${r.trusted ? '' : p.red('  NOT TRUSTED')}`);
  }
  printFindings(out, p, r.findings, { ...opts, showInfo: true });
  out.push('', p.dim('Only what the server shows to every visitor was looked at. No data was sent to it.'));
  return out.join('\n');
}

function renderExtensions(r, opts = {}) {
  const p = palette(opts.color);
  const out = [];
  out.push(p.bold(`vaglio · ${r.count} installed browser extension${r.count === 1 ? '' : 's'}`));
  if (!r.count) {
    out.push('', 'No extensions found. Use --dir <folder> to point at an Extensions folder or an unpacked extension.');
    return out.join('\n');
  }
  for (const e of r.extensions) {
    out.push('');
    out.push(`${gradeLabel(p, e.grade)} ${p.bold(e.name)}${e.version ? ` ${e.version}` : ''} ${p.dim(`· ${e.browser}${e.profile ? ` / ${e.profile}` : ''}`)}`);
    if (e.error) {
      out.push(`     could not be scanned: ${e.error}`);
      continue;
    }
    out.push(`     ${countsLine(e.counts)} ${p.dim(`· site access: ${Array.isArray(e.hostAccess) ? (e.hostAccess.length ? e.hostAccess.slice(0, 3).join(', ') : 'none') : e.hostAccess}`)}`);
    for (const t of e.top) out.push(`     ${sevLabel(p, t.severity)} ${t.title}`);
    if (e.hosts.length) out.push(p.dim(`     talks to: ${e.hosts.join(', ')}`));
    out.push(p.dim(`     details: vaglio scan "${e.dir}"`));
  }
  out.push('', p.dim('Grades reflect what an extension is able to do and what its code looks like, not whether it is malicious.'));
  out.push(p.dim('Many good extensions need broad access. Use the grade to decide which ones deserve a closer look.'));
  return out.join('\n');
}

function renderSite(r, opts = {}) {
  const p = palette(opts.color);
  const out = [];
  out.push(p.bold(`vaglio · ${r.host}`));
  out.push(p.dim(`${r.pages.length} page${r.pages.length === 1 ? '' : 's'} read in ${(r.ms / 1000).toFixed(1)}s${r.platform.hosting ? ` · runs on ${r.platform.hosting}` : ''}${r.platform.apps.length ? ` · ${r.platform.apps.join(', ')}` : ''}`));
  out.push('', `Grade ${gradeLabel(p, r.grade)}  ${r.score}/100  ${countsLine(r.counts)}`);
  out.push('', r.summary.text);
  const toFix = r.findings.filter((f) => f.severity !== 'info');
  if (toFix.length) {
    out.push('', p.bold('── Fix these first '.padEnd(64, '─')));
    toFix.forEach((f, i) => {
      out.push(`  ${String(i + 1).padStart(2)}. ${sevLabel(p, f.severity)} ${p.bold(f.title)}${f.points ? p.dim(`  +${f.points}`) : ''}`);
      if (f.scope) out.push(`               ${p.dim(`on ${f.scope}`)}`);
      else if (f.affected.length) out.push(`               ${p.blue(f.affected.slice(0, 3).join(', '))}${f.affectedTotal > 3 ? p.dim(` and ${f.affectedTotal - 3} more`) : ''}`);
      if (opts.all && f.detail) out.push(`               ${f.detail}`);
      if (f.fix) out.push(`               ${p.green('→')} ${f.fix}`);
      if (opts.all) for (const e of f.evidence.slice(0, 3)) out.push(`               ${p.dim(e.text)}`);
    });
  }
  const notes = r.findings.filter((f) => f.severity === 'info');
  if (notes.length) {
    out.push('', p.bold('── Worth knowing '.padEnd(64, '─')));
    for (const f of notes) out.push(`  ${sevLabel(p, 'info')} ${f.title}`);
  }
  if (r.fixPlan.headers) {
    const fmt = r.fixPlan.headers.formats[0];
    out.push('', p.bold(`── Header fixes for ${fmt.label} `.padEnd(64, '─')), p.dim(`  Add to: ${fmt.file}`), '');
    out.push(...fmt.code.split('\n').map((l) => `    ${l}`));
    if (r.fixPlan.headers.note) out.push('', p.dim(`  ${r.fixPlan.headers.note}`));
  }
  for (const [k, rec] of Object.entries(r.fixPlan.dns || {})) {
    out.push('', p.bold(`── DNS: ${k.toUpperCase()} `.padEnd(64, '─')), `    ${rec.record}`, `    ${rec.value}`, p.dim(`  ${rec.note}`));
  }
  const t = r.tls;
  if (t) {
    out.push('', p.bold('── Connection '.padEnd(64, '─')));
    out.push(`  Post-quantum key exchange  ${!t.postQuantum.tested ? p.dim('not tested') : t.postQuantum.hybridKeyExchange ? p.green(`yes  ${t.postQuantum.groups.join(', ')}`) : p.yellow('no')}`);
    out.push(`  TLS 1.3                    ${t.protocols.tls13 ? p.green('yes') : p.yellow('no')}`);
    out.push(`  TLS 1.0 / 1.1              ${t.protocols.legacy ? p.yellow(`accepted (${t.protocols.legacy})`) : 'refused'}`);
  }
  out.push('', p.dim('Passive scan: only what any visitor receives was read. Nothing was submitted or attacked.'));
  return out.join('\n');
}

function renderBoard(b, opts = {}) {
  const p = palette(opts.color);
  const { summarize } = require('./board');
  const sum = summarize(b);
  const out = [p.bold(`vaglio · ${b.title}`), p.dim(`Measured ${b.measuredAt.replace('T', ' ').slice(0, 16)} UTC with ${b.measuredWith}`)];
  out.push('', `${sum.pq} of ${sum.reachable} sites offer post-quantum key exchange. ${sum.legacy} still accept TLS 1.0 or 1.1.`);
  for (const cat of sum.categories) {
    out.push('', p.bold(`── ${cat.category} (${cat.pq}/${cat.reachable}) `.padEnd(64, '─')));
    const rows = b.entries.filter((e) => e.category === cat.category).sort((x, y) => (y.pq ? 1 : 0) - (x.pq ? 1 : 0) || x.name.localeCompare(y.name));
    for (const e of rows) {
      if (!e.reachable) {
        out.push(`  ${p.dim('?  ')} ${e.name.padEnd(22)} ${p.dim(`${e.host}: not reachable (${e.error})`)}`);
        continue;
      }
      const mark = e.pq === null ? p.dim('—  ') : e.pq ? p.green('PQ ') : p.yellow('no ');
      const extra = [e.tls13 ? null : 'no TLS 1.3', e.legacy ? `accepts ${e.legacy}` : null, e.trusted ? null : 'certificate not trusted'].filter(Boolean).join(', ');
      out.push(`  ${mark} ${e.name.padEnd(22)} ${p.dim(e.host)}${extra ? `  ${p.yellow(extra)}` : ''}`);
    }
  }
  return out.join('\n');
}

module.exports = { renderScan, renderDomain, renderExtensions, renderSite, renderBoard };
