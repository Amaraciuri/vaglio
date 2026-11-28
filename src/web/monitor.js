'use strict';
// Watch a site over time: scan it, compare with the last scan, and raise an alert when something
// that matters changes — a new script appears, the wallet connector or its version changes, a new
// serious finding, or the grade drops. Front-end attacks on crypto sites are caught exactly this way:
// a script nobody added suddenly shows up.
const { getRaw } = require('./net');

// A small, stable snapshot of what a scan saw. Values that change every scan (timing, report id)
// are left out so the diff only reacts to real change.
function fingerprint(report) {
  const scripts = new Set();
  const connectEndpoints = new Set();
  for (const tp of report.thirdParties || []) scripts.add(tp.domain);
  const wallet = {};
  for (const w of (report.wallet && report.wallet.stack) || []) wallet[w.id] = w.version || 'present';
  const serious = (report.findings || []).filter((f) => f.severity === 'critical' || f.severity === 'high').map((f) => f.id);
  return {
    host: report.host,
    at: report.scannedAt,
    grade: report.grade,
    score: report.score,
    scripts: [...scripts].sort(),
    wallet,
    walletConnects: !!(report.wallet && report.wallet.connects),
    serious: [...new Set(serious)].sort(),
    listed: (report.findings || []).some((f) => f.id === 'site-listed' || f.id === 'listed-resource'),
  };
}

const GRADE_ORDER = ['A', 'B', 'C', 'D', 'F'];
const worse = (a, b) => GRADE_ORDER.indexOf(a) > GRADE_ORDER.indexOf(b);

// Compares two fingerprints. Returns { changes:[{level, text}], alert }.
// alert is true when a change is worth waking someone for.
function diff(prev, next) {
  const changes = [];
  if (!prev) {
    changes.push({ level: 'info', text: `First scan of ${next.host}: grade ${next.grade}.` });
    return { changes, alert: false, baseline: true };
  }
  if (worse(next.grade, prev.grade)) changes.push({ level: 'high', text: `Grade dropped from ${prev.grade} to ${next.grade}.` });
  else if (worse(prev.grade, next.grade)) changes.push({ level: 'good', text: `Grade improved from ${prev.grade} to ${next.grade}.` });

  const newSerious = next.serious.filter((id) => !prev.serious.includes(id));
  const goneSerious = prev.serious.filter((id) => !next.serious.includes(id));
  for (const id of newSerious) changes.push({ level: 'high', text: `New serious finding: ${id}.` });
  for (const id of goneSerious) changes.push({ level: 'good', text: `Resolved: ${id}.` });

  const newScripts = next.scripts.filter((h) => !prev.scripts.includes(h));
  const goneScripts = prev.scripts.filter((h) => !next.scripts.includes(h));
  for (const h of newScripts) changes.push({ level: 'high', text: `New third-party script source: ${h}.` });
  for (const h of goneScripts) changes.push({ level: 'info', text: `No longer loads: ${h}.` });

  const walletIds = new Set([...Object.keys(prev.wallet), ...Object.keys(next.wallet)]);
  for (const id of walletIds) {
    const a = prev.wallet[id];
    const b = next.wallet[id];
    if (a && !b) changes.push({ level: 'info', text: `Wallet library removed: ${id}.` });
    else if (!a && b) changes.push({ level: 'high', text: `Wallet library added: ${id} (${b}).` });
    else if (a !== b) changes.push({ level: 'high', text: `Wallet library ${id} changed version: ${a} → ${b}.` });
  }
  if (!prev.listed && next.listed) changes.push({ level: 'high', text: 'The site or something it loads is now on a phishing or malware list.' });

  const alert = changes.some((c) => c.level === 'high');
  return { changes, alert, baseline: false };
}

// ---------- alert delivery ----------
// channels: { webhook, telegram:{token,chat}, discord } — all optional. fetchRaw(url, opts) for tests.
async function notify(host, report, result, channels = {}, fetchRaw = getRaw) {
  if (!result.changes.length) return { sent: [] };
  const high = result.changes.filter((c) => c.level === 'high');
  const title = result.alert ? `⚠️ vaglio: ${host} changed` : `vaglio: ${host}`;
  const lines = result.changes.map((c) => `${c.level === 'high' ? '• ' : c.level === 'good' ? '✓ ' : '· '}${c.text}`);
  const link = report.id ? `\nReport: ${channels.reportBase || ''}${report.id}` : '';
  const text = `${title}\nGrade ${report.grade} (${report.score}/100). ${high.length} change${high.length === 1 ? '' : 's'} to look at.\n${lines.join('\n')}${link}`;
  const sent = [];
  const post = async (name, url, body, headers) => {
    try {
      await fetchRaw(url, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body), headers: { 'content-type': 'application/json', ...headers }, timeoutMs: 10000 });
      sent.push(name);
    } catch (e) {
      sent.push(`${name} (failed: ${e.message})`);
    }
  };
  if (channels.telegram && channels.telegram.token && channels.telegram.chat) {
    await post('telegram', `https://api.telegram.org/bot${channels.telegram.token}/sendMessage`, { chat_id: channels.telegram.chat, text, disable_web_page_preview: true });
  }
  if (channels.discord) await post('discord', channels.discord, { content: text.slice(0, 1900) });
  if (channels.webhook) await post('webhook', channels.webhook, { host, grade: report.grade, score: report.score, alert: result.alert, changes: result.changes, reportId: report.id || null, at: report.scannedAt });
  return { sent, text };
}

module.exports = { fingerprint, diff, notify };
