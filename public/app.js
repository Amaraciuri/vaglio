'use strict';
// vaglio web page. Every value that comes from a scanned site is inserted as text, never as HTML.

(() => {
  const $ = (id) => document.getElementById(id);
  const SVGNS = 'http://www.w3.org/2000/svg';

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  function svg(tag, attrs) {
    const el = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
    return el;
  }

  // ---------- the sieve: one hole per check ----------
  // 'https' sits in the middle; every other check fills concentric rings, in the order the
  // report lists them, so the sieve grows with the checks instead of a fixed layout.
  const CENTER = 'https';
  const ORDER = [
    'redirect', 'cert', 'cert-expiry', 'tls13', 'legacy-tls', 'pq', 'hsts', 'csp',
    'framing', 'nosniff', 'referrer', 'permissions', 'banner', 'cookies', 'cookies-httponly', 'mixed', 'forms', 'sri',
    'service-keys', 'secrets', 'libraries', 'blocklists', 'lookalike', 'injected', 'redirects', 'drainer', 'wallet', 'uploads',
    'spf', 'dmarc', 'dnssec', 'caa', 'subdomains', 'registrar', 'exposed-files', 'open-database',
  ];
  const RINGS = [{ r: 42, n: 8, hr: 10 }, { r: 72, n: 12, hr: 8.5 }, { r: 99, n: 16, hr: 7 }];
  const STATE_WORD = { pass: 'passed', skip: 'not checked', note: 'note', low: 'low', medium: 'medium', high: 'high', critical: 'critical' };

  function sieve(checks, opts = {}) {
    const byId = new Map((checks || []).map((c) => [c.id, c]));
    const present = (checks || []).map((c) => c.id);
    // Keep known checks in their ring order, then any unknown ones, so the layout never silently drops a hole.
    const ids = checks ? [...ORDER.filter((id) => byId.has(id)), ...present.filter((id) => id !== CENTER && !ORDER.includes(id))] : ORDER;
    const root = svg('svg', { viewBox: '0 0 240 240', role: opts.label ? 'img' : 'presentation' });
    if (opts.label) root.setAttribute('aria-label', opts.label);
    const g = svg('g', {});
    if (opts.shaking) g.setAttribute('class', 'shaking');
    g.append(svg('circle', { cx: 120, cy: 120, r: 112, class: 'sieve-mesh' }));
    g.append(svg('circle', { cx: 120, cy: 120, r: 115, class: 'sieve-rim' }));
    const holes = [[CENTER, 120, 120, 12]];
    let i = 0;
    for (const ring of RINGS) {
      const slice = ids.slice(i, i + ring.n);
      slice.forEach((id, k) => {
        const a = (k / ring.n) * Math.PI * 2 - Math.PI / 2 + (RINGS.indexOf(ring) % 2 ? Math.PI / ring.n : 0);
        holes.push([id, 120 + ring.r * Math.cos(a), 120 + ring.r * Math.sin(a), ring.hr]);
      });
      i += ring.n;
    }
    // Any remaining checks beyond the rings go in one more outer ring.
    const rest = ids.slice(i);
    rest.forEach((id, k) => {
      const a = (k / rest.length) * Math.PI * 2 - Math.PI / 2 + Math.PI / rest.length;
      holes.push([id, 120 + 99 * Math.cos(a), 120 + 99 * Math.sin(a), 7]);
    });
    holes.forEach(([id, x, y, r], i) => {
      const c = byId.get(id);
      const state = c ? c.status : 'idle';
      const hole = svg('circle', { cx: x.toFixed(1), cy: y.toFixed(1), r, class: `hole ${opts.reveal ? 'idle' : state}` });
      if (c) {
        const t = svg('title', {});
        t.textContent = `${c.label}: ${STATE_WORD[c.status] || c.status}`;
        hole.append(t);
      }
      if (opts.reveal) {
        hole.style.transitionDelay = `${i * 35}ms`;
        requestAnimationFrame(() => requestAnimationFrame(() => hole.setAttribute('class', `hole ${state}`)));
      }
      g.append(hole);
    });
    root.append(g);
    return root;
  }

  // ---------- views ----------
  const views = ['intro', 'covers', 'progress', 'error', 'report'];
  function show(...ids) {
    for (const v of views) $(v).hidden = !ids.includes(v);
  }

  let STEPS = [
    { id: 'connect', label: 'Reaching the site' }, { id: 'https', label: 'HTTPS and redirects' }, { id: 'pages', label: 'Reading pages' },
    { id: 'code', label: 'Checking the code the pages load' }, { id: 'tls', label: 'Encryption and post-quantum' }, { id: 'dns', label: 'Domain and email records' },
    { id: 'subdomains', label: 'Subdomains' }, { id: 'libraries', label: 'Known vulnerabilities in libraries' },
    { id: 'threats', label: 'Malware, phishing and wallet safety' }, { id: 'report', label: 'Writing the report' },
  ];
  fetch('/api/steps').then((r) => (r.ok ? r.json() : null)).then((s) => { if (Array.isArray(s)) STEPS = s; }).catch(() => {});

  let source = null;
  function setBusy(busy) {
    $('scan-button').disabled = busy;
    $('scan-button').textContent = busy ? 'Scanning…' : 'Scan site';
  }

  function startScan(value, opts = {}) {
    const target = value.trim();
    const note = $('form-note');
    if (!target) {
      note.textContent = 'Enter the address of a website, for example yourwebsite.com.';
      note.classList.add('is-error');
      $('target').focus();
      return;
    }
    note.classList.remove('is-error');
    note.textContent = 'Passive only: nothing is submitted, guessed or attacked. Each report gets its own link, seen only by people you share it with.';
    if (source) source.close();
    setBusy(true);
    $('progress-title').textContent = `${opts.deep ? 'Owner check of' : 'Scanning'} ${target.replace(/^https?:\/\//i, '').replace(/\/$/, '')}`;
    $('progress-note').textContent = 'This usually takes 20 to 60 seconds.';
    const list = $('steps');
    list.replaceChildren(...STEPS.map((s) => h('li', { 'data-step': s.id }, h('span', {}, s.label, ' ', h('span', { class: 'step-note' })))));
    $('progress-sieve').replaceChildren(sieve(null, { shaking: true }));
    show('intro', 'progress');
    $('progress').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });

    let finished = false;
    source = new EventSource(`/api/scan?url=${encodeURIComponent(target)}${opts.deep ? '&deep=1' : ''}${opts.fresh ? '&fresh=1' : ''}`);
    source.addEventListener('progress', (e) => {
      const p = JSON.parse(e.data);
      const li = list.querySelector(`[data-step="${p.step}"]`);
      if (!li) return;
      li.className = p.state;
      li.querySelector('.step-note').textContent = p.note ? `(${p.note})` : p.state === 'skip' ? '(not applicable)' : '';
    });
    source.addEventListener('queued', (e) => {
      const p = JSON.parse(e.data);
      $('progress-note').textContent = `Other scans are running. Yours is number ${p.position} in line and starts automatically.`;
    });
    source.addEventListener('done', async (e) => {
      finished = true;
      source.close();
      const { id } = JSON.parse(e.data);
      history.pushState({ id }, '', `/r/${id}`);
      await loadReport(id);
      setBusy(false);
    });
    source.addEventListener('failed', (e) => {
      finished = true;
      source.close();
      const d = JSON.parse(e.data);
      fail(d.message, d.verify ? { record: d.verify, target } : null);
    });
    source.onerror = () => {
      if (finished) return;
      finished = true;
      source.close();
      fail('The connection to the scanner was lost. Check your connection and try again.');
    };
  }

  function fail(message, verify) {
    setBusy(false);
    $('error-message').textContent = message;
    const box = $('error');
    box.querySelectorAll('.verify-box').forEach((n) => n.remove());
    if (verify) box.append(h('div', { class: 'verify-box' }, verifyBlock(verify.record, verify.target)));
    show('intro', 'error');
  }

  function verifyBlock(v, target) {
    return [
      h('div', { class: 'records' },
        h('div', {}, h('p', { class: 'code-where' }, 'Record name'), h('pre', {}, h('code', {}, v.name)), h('div', { class: 'code-actions' }, copyButton(() => v.name))),
        h('div', {}, h('p', { class: 'code-where' }, `Type ${v.type}, value`), h('pre', {}, h('code', {}, v.value)), h('div', { class: 'code-actions' }, copyButton(() => v.value)))),
      h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => startScan(target, { deep: true }) }, 'Run the owner checks')),
    ];
  }

  async function loadReport(id) {
    let r;
    try {
      const res = await fetch(`/api/report/${encodeURIComponent(id)}`);
      r = await res.json();
      if (!res.ok) throw new Error(r.message || 'This report could not be loaded.');
    } catch (e) {
      fail(e.message || 'This report could not be loaded.');
      return;
    }
    renderReport(r);
  }

  // ---------- report ----------
  const SEV_SENTENCE = {
    critical: ['Critical', 'fix it today.'], high: ['High', 'fix it this week.'], medium: ['Medium', 'worth fixing soon.'],
    low: ['Low', 'fix when convenient.'], info: ['Note', 'no action needed unless it applies to you.'],
  };
  const fmtDate = (iso) => {
    try {
      return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    } catch {
      return iso;
    }
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  function copyButton(getText, label = 'Copy') {
    const b = h('button', { class: 'btn quiet', type: 'button' }, label);
    b.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(getText());
        b.textContent = 'Copied';
      } catch {
        b.textContent = 'Select and copy by hand';
      }
      setTimeout(() => (b.textContent = label), 2000);
    });
    return b;
  }

  function section(id, title, ...content) {
    return h('section', { class: 'section', id, 'aria-labelledby': `${id}-title` }, h('h2', { id: `${id}-title` }, title), ...content);
  }

  function fixItem(f, r) {
    const [word, rest] = SEV_SENTENCE[f.severity] || SEV_SENTENCE.info;
    const body = h('div', { class: 'fix-body' });
    body.append(h('p', { class: 'sev-label' }, h('strong', {}, `${word}:`), ` ${rest}`));
    if (f.detail) body.append(h('div', {}, h('h3', {}, 'Why it matters'), h('p', {}, f.detail)));
    const how = h('div', {}, h('h3', {}, 'How to fix it'));
    if (f.fix) how.append(h('p', {}, f.fix));
    const headerKeys = ['hsts', 'framing', 'nosniff', 'referrer', 'permissions'];
    if (f.fixKey && headerKeys.includes(f.fixKey) && r.fixPlan && r.fixPlan.headers) {
      how.append(h('p', {}, h('a', { href: '#header-fixes' }, 'Ready-made configuration for your platform'), ', with all the header fixes together.'));
    }
    const rec = f.fixKey && r.fixPlan && r.fixPlan.dns && r.fixPlan.dns[f.fixKey];
    if (rec) how.append(recordBlock(rec));
    body.append(how);
    if (f.affected && f.affected.length && !f.scope) {
      body.append(
        h('div', {}, h('h3', {}, 'Where'),
          h('ul', { class: 'where' }, f.affected.map((a) => h('li', {}, a)), f.affectedTotal > f.affected.length ? h('li', { class: 'muted' }, `and ${f.affectedTotal - f.affected.length} more`) : null)),
      );
    }
    if (f.evidence && f.evidence.length) {
      body.append(
        h('div', {}, h('h3', {}, 'What we saw'),
          h('ul', { class: 'evidence' }, f.evidence.map((e) => h('li', {}, e.where ? h('span', { class: 'ev-where' }, e.label ? `${e.label}, in ${e.where}` : e.where) : null, e.text)))),
      );
    }
    const summary = h('summary', {},
      h('span', { class: `dot ${f.severity}`, 'aria-hidden': 'true' }),
      h('span', {}, h('span', { class: 'fix-title' }, f.title), f.scope ? h('span', { class: 'fix-scope' }, `On ${f.scope}`) : null),
      f.points ? h('span', { class: 'fix-points', title: 'Points this fix adds to the score' }, `+${f.points}`) : h('span', {}));
    return h('li', { class: 'fix' }, h('details', {}, summary, body));
  }

  function recordBlock(rec) {
    return h('div', { class: 'code-block' },
      h('p', { class: 'code-where' }, `DNS record: ${rec.record}`),
      h('pre', {}, h('code', {}, rec.value)),
      h('div', { class: 'code-actions' }, copyButton(() => rec.value), rec.note ? h('span', {}, rec.note) : null));
  }

  function headerFixSection(plan) {
    const code = h('code', {});
    const where = h('p', { class: 'code-where' });
    const buttons = h('div', { class: 'platforms', role: 'group', 'aria-label': 'Where your site runs' });
    let current = plan.formats[0];
    const select = (fmt) => {
      current = fmt;
      code.textContent = fmt.code;
      where.textContent = `Add to: ${fmt.file}`;
      for (const b of buttons.children) b.setAttribute('aria-pressed', String(b.dataset.id === fmt.id));
    };
    for (const fmt of plan.formats) {
      const b = h('button', { type: 'button', 'data-id': fmt.id, 'aria-pressed': 'false' }, fmt.label, fmt.id === plan.preferred ? ' (detected)' : '');
      b.addEventListener('click', () => select(fmt));
      buttons.append(b);
    }
    select(current);
    return section('header-fixes', 'All header fixes in one place',
      h('p', { class: 'section-intro' }, 'These headers all go in the same place, so one change covers every page. Choose where your site runs.'),
      buttons,
      h('div', { class: 'code-block' }, where, h('pre', {}, code), h('div', { class: 'code-actions' }, copyButton(() => current.code), plan.note ? h('span', {}, plan.note) : null)));
  }

  function facts(rows) {
    return h('dl', { class: 'facts' }, rows.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  }
  const yesNo = (v) => (v ? 'yes' : 'no');

  function renderReport(r) {
    const el = $('report');
    el.replaceChildren();
    const sieveBox = h('div', { class: 'verdict-sieve' }, sieve(r.checks, { reveal: true, label: `${r.checks.filter((c) => c.status === 'pass').length} checks passed, ${r.checks.filter((c) => !['pass', 'skip', 'note'].includes(c.status)).length} caught a problem` }));
    const host = r.host;
    el.append(
      h('header', { class: 'verdict' }, sieveBox,
        h('div', {},
          h('div', { class: 'grade-line' }, h('span', { class: `grade ${r.grade}`, 'aria-label': `Grade ${r.grade}` }, r.grade), h('span', { class: 'score' }, `${r.score}`, h('small', {}, ' out of 100'))),
          h('h1', { class: 'site-name' }, host),
          h('p', { class: 'scan-meta' }, `Scanned ${fmtDate(r.scannedAt)}, ${plural(r.pages.length, 'page', 'pages')} read${r.deep ? ', owner checks included' : ''}.`),
          h('p', { class: 'summary' }, r.summary.text, r.summary.ai ? h('span', { class: 'summary-source' }, 'Summary written by Claude from the findings below. The grade comes from fixed rules.') : null),
          h('div', { class: 'actions' },
            copyButton(() => location.href, 'Copy link'),
            h('button', { class: 'btn quiet', type: 'button', onclick: () => window.print() }, 'Save as PDF'),
            h('button', { class: 'btn quiet', type: 'button', onclick: () => { $('target').value = r.target; startScan(r.target, { fresh: true, deep: !!r.deep }); } }, 'Scan again')))),
    );

    const toFix = r.findings.filter((f) => f.severity !== 'info');
    const notes = r.findings.filter((f) => f.severity === 'info');
    el.append(
      section('fixes', toFix.length ? `Fix these first (${toFix.length})` : 'Nothing to fix',
        toFix.length
          ? [h('p', { class: 'section-intro' }, 'In order of importance. Each problem is listed once, however many pages it affects. Open one to see why it matters and how to fix it.'), h('ol', { class: 'fixes' }, toFix.map((f) => fixItem(f, r)))]
          : h('p', { class: 'section-intro' }, `None of the ${r.checks.length} checks found a problem. Keep software updated and run a scan again after big changes.`)),
    );
    if (notes.length) {
      el.append(section('notes', 'Worth knowing',
        h('ul', { class: 'notes' }, notes.map((f) => h('li', {}, h('span', { class: 'dot info', 'aria-hidden': 'true' }), h('div', {}, h('strong', {}, f.title), h('p', { class: 'note-detail' }, f.detail, f.fix ? ` ${f.fix}` : '')))))));
    }
    if (r.fixPlan && r.fixPlan.headers) el.append(headerFixSection(r.fixPlan.headers));
    const recs = r.fixPlan && r.fixPlan.dns ? Object.entries(r.fixPlan.dns) : [];
    if (recs.length) {
      const names = { spf: 'SPF', dmarc: 'DMARC', caa: 'CAA' };
      el.append(section('dns-fixes', 'DNS records to add',
        h('p', { class: 'section-intro' }, 'Add these at the company that manages your domain’s DNS. Changes can take up to an hour to appear.'),
        h('div', { class: 'records' }, recs.map(([k, rec]) => h('div', {}, h('h3', {}, names[k] || k), recordBlock(rec))))));
    }

    if (!r.deep) {
      const slot = h('div', {});
      el.append(section('owner', 'Is this your site? Unlock two more checks',
        h('p', { class: 'section-intro' }, 'Owners can also check for files that should never be public (.env, the .git folder, database dumps, backups) and for database tables anyone can read with the key in your site code. These checks only ask for row counts and never copy data. To run them, prove the domain is yours with one DNS record.'),
        h('div', { class: 'actions' }, h('button', { class: 'btn quiet', type: 'button', onclick: async (ev) => {
          ev.target.disabled = true;
          try {
            const v = await (await fetch(`/api/verify?host=${encodeURIComponent(r.host)}`)).json();
            slot.replaceChildren(h('p', { class: 'section-intro' }, `Add this TXT record where you manage the DNS of ${r.apex || r.host}. It can take a few minutes to appear.`), ...verifyBlock(v, r.target));
          } catch {
            slot.replaceChildren(h('p', {}, 'The verification record could not be loaded. Try again.'));
            ev.target.disabled = false;
          }
        } }, 'Show my verification record')),
        slot));
    }

    // Everything checked
    const groups = new Map();
    for (const c of r.checks) {
      if (!groups.has(c.section)) groups.set(c.section, []);
      groups.get(c.section).push(c);
    }
    el.append(section('checked', 'Everything we checked',
      h('div', { class: 'legend' }, ['pass', 'note', 'low', 'medium', 'high', 'critical', 'skip'].map((s) => h('span', {}, h('span', { class: `dot ${s}`, 'aria-hidden': 'true' }), STATE_WORD[s]))),
      h('div', { class: 'checklist' }, [...groups.entries()].map(([name, list]) => h('div', {}, h('h3', {}, name),
        h('ul', {}, list.map((c) => h('li', {}, h('span', { class: `dot ${c.status}`, 'aria-hidden': 'true' }), h('span', {}, c.label, ' ', h('span', { class: 'state' }, STATE_WORD[c.status]))))))))));

    // Connection
    const t = r.tls;
    const rd = r.https.httpRedirect;
    el.append(section('connection', 'Connection',
      facts([
        ['Final address', r.url],
        ['Runs on', [r.platform.hosting, r.platform.apps.length ? `built with ${r.platform.apps.join(', ')}` : null].filter(Boolean).join(', ') || 'not detected'],
        ['http:// version', rd ? (rd.error ? 'not reachable (port 80 closed)' : `status ${rd.status}${rd.location ? `, sends visitors to ${rd.location}` : ''}`) : 'not checked'],
        t && ['TLS 1.3', yesNo(t.protocols.tls13)],
        t && ['TLS 1.2', t.protocols.tls12 ? 'accepted' : 'not accepted'],
        t && ['TLS 1.0 / 1.1', t.protocols.legacy ? `accepted (${t.protocols.legacy})` : 'refused'],
        t && ['Post-quantum key exchange', !t.postQuantum.tested ? 'not tested' : t.postQuantum.hybridKeyExchange ? `yes (${t.postQuantum.groups.join(', ')})` : 'no'],
        t && t.negotiated && ['Used by default', [t.negotiated.protocol, t.negotiated.group, t.negotiated.cipher].filter(Boolean).join(', ')],
        t && t.certificate && ['Certificate', `${String(t.certificate.keyType).toUpperCase()}${t.certificate.keySize ? ` ${t.certificate.keySize}-bit` : t.certificate.curve ? ` ${t.certificate.curve}` : ''}, issued by ${t.certificate.issuer || 'unknown'}, valid until ${t.certificate.validTo || 'unknown'}${t.trusted ? '' : ', not trusted'}`],
      ])));

    if (r.headers.length) {
      el.append(section('headers', 'Headers on the pages we read',
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Header'), h('th', {}, 'Set correctly on'), h('th', {}, 'Value seen'))),
          h('tbody', {}, r.headers.map((row) => h('tr', {}, h('td', {}, row.label), h('td', {}, `${row.ok} of ${row.total} pages${row.weak ? ` (${row.weak} weak)` : ''}`), h('td', { class: 'value' }, row.value || '—'))))))));
    }

    const d = r.dns;
    if (d && d.checked) {
      el.append(section('domain', 'Domain and email',
        facts([
          ['Email servers (MX)', d.mx.length ? d.mx.join(', ') : d.nullMx ? 'none, declared on purpose (null MX)' : 'none: the domain does not receive email'],
          ['SPF', d.spf.length ? d.spf.join('  |  ') : 'none'],
          ['DMARC', d.dmarc || 'none'],
          ['DNSSEC', d.dnssec ? 'on' : 'off'],
          ['CAA', d.caa.length ? d.caa.join(', ') : 'none'],
        ])));
    }
    if (r.registration) {
      const reg = r.registration;
      el.append(section('registration', 'Domain registration',
        facts([
          ['Registrar', reg.registrar || 'not shown'],
          ['Registered', reg.registered ? fmtDate(reg.registered) : 'unknown'],
          ['Expires', reg.expires ? fmtDate(reg.expires) : 'unknown'],
          ['Transfer lock', reg.locked ? 'on' : 'off'],
        ])));
    }
    if (r.wallet && r.wallet.connects) {
      el.append(section('wallet', 'Wallet connection',
        h('p', { class: 'section-intro' }, 'This site connects crypto wallets. That makes it a target: most attacks on dapps work by slipping bad code into the page, so where the wallet code comes from matters.'),
        h('ul', { class: 'plain-list' }, r.wallet.stack.map((w) => h('li', {}, h('strong', {}, w.name), w.version ? ` ${w.version}` : '', ': ', w.how.map((x) => ({ bundled: 'bundled with the site', 'cdn-pinned': 'from a CDN, fixed version', 'cdn-pinned-sri': 'from a CDN, fixed version with integrity check', 'cdn-floating': 'from a CDN, no fixed version' })[x] || x).join('; '))))));
    }
    const sub = r.subdomains;
    if (sub && sub.names.length) {
      el.append(section('subdomains', `Subdomains (${sub.total})`,
        h('p', { class: 'section-intro' }, `Names that appear in public certificate logs (source: ${sub.source}). The first 25 were checked for records pointing at names that no longer exist.`),
        h('ul', { class: 'sublist' }, sub.names.map((s) => h('li', { class: s.dangling ? 'warn' : null }, s.name, s.dangling ? ` → ${s.cname} (does not exist)` : '')))));
    }
    if (r.thirdParties.length) {
      el.append(section('third-parties', `Other services your pages load (${r.thirdParties.length})`,
        h('p', { class: 'section-intro' }, 'Each of these can run code or collect data on your pages. Remove the ones you no longer use.'),
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Domain'), h('th', {}, 'Service'), h('th', {}, 'Loaded as'), h('th', {}, 'Pages'))),
          h('tbody', {}, r.thirdParties.map((tp) => h('tr', {}, h('td', {}, tp.domain), h('td', {}, tp.name || '—'), h('td', {}, tp.kinds.join(', ')), h('td', {}, String(tp.pages)))))))));
    }
    if (r.libraries.length) {
      el.append(section('libraries', 'JavaScript libraries we identified',
        h('ul', { class: 'plain-list' }, r.libraries.map((l) => h('li', {}, h('strong', {}, `${l.name} ${l.version}`), l.bundledBy ? ` (bundled with ${l.bundledBy})` : '', ': ',
          l.vulns === null ? 'not checked' : l.vulns.length ? plural(l.vulns.length, 'known vulnerability', 'known vulnerabilities') : 'no known vulnerabilities')))));
    }
    el.append(section('pages', `Pages read (${r.pages.length})`,
      h('ul', { class: 'plain-list' }, r.pages.map((p) => h('li', {}, p.title ? `${p.title}: ` : '', h('span', { class: 'muted' }, p.url), p.status >= 400 ? ` (status ${p.status})` : '')))));
    if (r.id) {
      const link = `${location.origin}/r/${r.id}`;
      const img = `${location.origin}/badge/${r.id}.svg`;
      const html = `<a href="${link}"><img src="${img}" alt="vaglio security grade ${r.grade}"></a>`;
      const md = `[![vaglio security grade ${r.grade}](${img})](${link})`;
      el.append(section('badge', 'Show this grade',
        h('p', { class: 'section-intro' }, 'A small badge for your site or your README. It shows this report, with its date, and links back to it.'),
        h('p', {}, h('img', { src: `/badge/${r.id}.svg`, alt: `vaglio security grade ${r.grade}`, height: '20' })),
        h('div', { class: 'records' },
          h('div', {}, h('p', { class: 'code-where' }, 'HTML'), h('pre', {}, h('code', {}, html)), h('div', { class: 'code-actions' }, copyButton(() => html))),
          h('div', {}, h('p', { class: 'code-where' }, 'Markdown'), h('pre', {}, h('code', {}, md)), h('div', { class: 'code-actions' }, copyButton(() => md))))));
    }
    el.append(h('aside', { class: 'limits' }, h('h3', {}, 'What this scan does not cover'), h('ul', {}, r.limits.map((x) => h('li', {}, x)))));

    show('report');
    document.title = `${host}: grade ${r.grade} · vaglio`;
    window.scrollTo({ top: 0 });
  }

  // ---------- post-quantum board ----------
  async function renderBoard() {
    const el = $('report');
    el.replaceChildren(h('p', { class: 'muted' }, 'Loading measurements…'));
    show('report');
    let b;
    try {
      const res = await fetch('/api/board');
      if (!res.ok) throw new Error();
      b = await res.json();
    } catch {
      el.replaceChildren(h('p', {}, 'No measurements yet.'));
      return;
    }
    const live = b.entries.filter((e) => e.reachable);
    const pq = live.filter((e) => e.pq).length;
    const cats = [...new Set(b.entries.map((e) => e.category))];
    const when = fmtDate(b.measuredAt);
    el.replaceChildren(
      h('header', { class: 'board-head' },
        h('h1', {}, 'Who already protects your connection against quantum computers?'),
        h('p', { class: 'lede' }, `Banks, crypto exchanges, wallets and payment companies, checked from the outside the way any browser connects. Measured ${when}${b.measuredFrom ? ` from ${b.measuredFrom}` : ''}.`),
        h('div', { class: 'board-figures' },
          h('div', {}, h('strong', {}, `${pq} of ${live.length}`), h('span', {}, 'sites offer post-quantum key exchange')),
          cats.map((c) => {
            const l = live.filter((e) => e.category === c);
            return h('div', {}, h('strong', {}, `${l.filter((e) => e.pq).length}/${l.length}`), h('span', {}, c));
          }))),
      ...cats.map((c) => {
        const rows = b.entries.filter((e) => e.category === c).sort((x, y) => (y.pq ? 1 : 0) - (x.pq ? 1 : 0) || x.name.localeCompare(y.name));
        const l = rows.filter((e) => e.reachable);
        return section(`cat-${c.toLowerCase().replace(/[^a-z]+/g, '-')}`, h('span', {}, c, ' ', h('span', { class: 'cat-count' }, `(${l.filter((e) => e.pq).length} of ${l.length})`)),
          h('div', { class: 'table-wrap' }, h('table', {},
            h('thead', {}, h('tr', {}, h('th', {}, 'Site'), h('th', {}, 'Post-quantum'), h('th', {}, 'TLS 1.3'), h('th', {}, 'Retired TLS 1.0/1.1'), h('th', { class: 'col-cert' }, 'Certificate'))),
            h('tbody', {}, rows.map((e) => e.reachable
              ? h('tr', {},
                h('td', {}, e.name, h('span', { class: 'row-host' }, e.host)),
                h('td', {}, e.pq === null ? 'not tested' : e.pq ? h('span', { class: 'pq-yes' }, 'yes') : h('span', { class: 'pq-no' }, 'not yet')),
                h('td', {}, e.tls13 ? 'yes' : h('span', { class: 'pq-no' }, 'no')),
                h('td', {}, e.legacy ? h('span', { class: 'pq-no' }, `accepted (${e.legacy.replace('TLSv', '')})`) : 'refused'),
                h('td', { class: 'col-cert' }, e.cert && e.cert.keyType ? `${String(e.cert.keyType).toUpperCase()}${e.cert.keySize ? ` ${e.cert.keySize}` : ''}${e.cert.issuer ? `, ${e.cert.issuer}` : ''}` : '—'))
              : h('tr', {}, h('td', {}, e.name, h('span', { class: 'row-host' }, e.host)), h('td', { colspan: '4', class: 'muted' }, `did not answer our test connection (${e.error})`)))))));
      }),
      h('aside', { class: 'limits' },
        h('h3', {}, 'How this is measured'),
        h('ul', {},
          h('li', {}, 'Post-quantum means the site accepts the hybrid key exchange X25519MLKEM768 that current browsers offer: connections recorded today cannot be decrypted later by a quantum computer.'),
          h('li', {}, '“Not yet” does not mean the site is unsafe today. It means traffic recorded now could become readable once that cryptography is broken.'),
          h('li', {}, 'Only the public website is checked, not mobile apps or internal systems. Large sites use CDNs, so results can differ between regions.'),
          h('li', {}, `Anyone can repeat it: vaglio board, or vaglio domain <site> for a single one. Measured with ${b.measuredWith}.`))),
    );
    document.title = 'Post-quantum board · vaglio';
    window.scrollTo({ top: 0 });
  }

  // Printing opens every finding so the PDF is complete.
  let closedBeforePrint = [];
  window.addEventListener('beforeprint', () => {
    closedBeforePrint = [...document.querySelectorAll('#report details:not([open])')];
    closedBeforePrint.forEach((d) => (d.open = true));
  });
  window.addEventListener('afterprint', () => closedBeforePrint.forEach((d) => (d.open = false)));

  function route() {
    const m = /^\/r\/([0-9a-f-]{36})$/.exec(location.pathname);
    if (m) {
      loadReport(m[1]);
    } else if (location.pathname === '/board') {
      renderBoard();
    } else {
      if (source) source.close();
      setBusy(false);
      $('intro-sieve').replaceChildren(sieve(null));
      show('intro', 'covers');
      document.title = 'vaglio · website security check';
    }
  }

  $('scan-form').addEventListener('submit', (e) => {
    e.preventDefault();
    startScan($('target').value);
  });
  window.addEventListener('popstate', route);
  const preset = new URLSearchParams(location.search).get('url');
  if (preset) $('target').value = preset;
  route();
})();
