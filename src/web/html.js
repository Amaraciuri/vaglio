'use strict';
// Just enough HTML reading for a security review: tags and attributes, not a full parser.
// Pages are read as text and never executed.

const ATTR = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function decodeEntities(s) {
  return s
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#0*39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#x2F;|&#0*47;/gi, '/');
}

function attrs(tagText) {
  const out = {};
  const body = tagText.replace(/^<\s*[\w:-]+/, '').replace(/\/?>$/, '');
  ATTR.lastIndex = 0;
  let m;
  while ((m = ATTR.exec(body))) {
    const k = m[1].toLowerCase();
    if (out[k] !== undefined) continue;
    out[k] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return out;
}

function tags(html, name) {
  const re = new RegExp(`<${name}\\b[^>]*>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(html))) out.push({ at: m.index, attrs: attrs(m[0]) });
  return out;
}

function resolve(href, base) {
  if (!href) return null;
  const h = href.trim();
  if (!h || /^(javascript|data|mailto|tel|blob|about):/i.test(h) || h.startsWith('#')) return null;
  try {
    const u = new URL(h, base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    return u;
  } catch {
    return null;
  }
}

/**
 * Pulls out what the checks need from one page.
 */
function readPage(html, baseUrl) {
  // Comments can hold commented-out markup that is not part of the page.
  const clean = html.replace(/<!--[\s\S]*?-->/g, '');
  let base = baseUrl;
  const baseTag = tags(clean, 'base')[0];
  if (baseTag && baseTag.attrs.href) {
    const b = resolve(baseTag.attrs.href, baseUrl);
    if (b) base = b.href;
  }

  const scripts = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let m;
  while ((m = scriptRe.exec(clean))) {
    const a = attrs(`<script${m[1]}>`);
    const type = (a.type || '').toLowerCase();
    if (a.src) {
      const u = resolve(a.src, base);
      if (u) scripts.push({ url: u.href, integrity: a.integrity || null, at: m.index, type });
    } else if (m[2].trim() && !/json|template|x-tmpl|text\/html/.test(type)) {
      scripts.push({ inline: m[2], at: m.index, type });
    }
  }

  const links = [];
  for (const t of tags(clean, 'a')) {
    const u = resolve(t.attrs.href, base);
    if (u) links.push(u.href);
  }
  const stylesheets = tags(clean, 'link')
    .filter((t) => /(^|\s)stylesheet(\s|$)/i.test(t.attrs.rel || ''))
    .map((t) => ({ url: (resolve(t.attrs.href, base) || {}).href, integrity: t.attrs.integrity || null, at: t.at }))
    .filter((s) => s.url);
  const tiny = (v) => v !== undefined && /^\s*[01](px)?\s*$/i.test(v);
  const frames = ['iframe', 'frame', 'embed', 'object']
    .flatMap((n) => tags(clean, n).map((t) => ({
      url: (resolve(t.attrs.src || t.attrs.data, base) || {}).href,
      at: t.at,
      hidden: t.attrs.hidden !== undefined || tiny(t.attrs.width) || tiny(t.attrs.height) || /display\s*:\s*none|visibility\s*:\s*hidden|(?:width|height)\s*:\s*[01]px|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)/i.test(t.attrs.style || ''),
    })))
    .filter((f) => f.url);
  const media = ['img', 'audio', 'video', 'source']
    .flatMap((n) => tags(clean, n).map((t) => ({ url: (resolve(t.attrs.src, base) || {}).href, at: t.at })))
    .filter((f) => f.url);

  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)(?:<\/form\s*>|$)/gi;
  while ((m = formRe.exec(clean))) {
    const a = attrs(`<form${m[1]}>`);
    const action = a.action ? resolve(a.action, base) : resolve(base, base);
    const inner = m[2].slice(0, 20000);
    const fields = [];
    for (const t of [...tags(inner, 'input'), ...tags(inner, 'textarea').map((x) => ({ ...x, attrs: { ...x.attrs, type: 'textarea' } })), ...tags(inner, 'select').map((x) => ({ ...x, attrs: { ...x.attrs, type: 'select' } }))]) {
      fields.push({
        name: t.attrs.name || null,
        type: (t.attrs.type || 'text').toLowerCase(),
        value: t.attrs.value ?? null,
        accept: t.attrs.accept ?? null,
        required: t.attrs.required !== undefined,
        placeholder: t.attrs.placeholder || null,
      });
      if (fields.length >= 60) break;
    }
    // First option of each select, so a test submission can pick a valid value.
    for (const sel of inner.matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select\s*>/gi)) {
      const name = attrs(`<select${sel[1]}>`).name;
      const opt = /<option\b[^>]*>([^<]*)/i.exec(sel[2]);
      const f = fields.find((x) => x.type === 'select' && x.name === name);
      if (f && opt) f.value = attrs(opt[0]).value ?? opt[1].trim();
    }
    forms.push({
      at: m.index,
      action: action ? action.href : null,
      method: (a.method || 'get').toLowerCase(),
      enctype: (a.enctype || '').toLowerCase() || null,
      password: fields.some((f) => f.type === 'password'),
      files: fields.filter((f) => f.type === 'file').map((f) => ({ name: f.name, accept: f.accept })),
      fields,
      captcha: /g-recaptcha|h-captcha|cf-turnstile|data-sitekey|friendly-captcha|frc-captcha/i.test(inner),
      text: inner.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 1500),
    });
  }
  const refresh = tags(clean, 'meta')
    .filter((t) => (t.attrs['http-equiv'] || '').toLowerCase() === 'refresh')
    .map((t) => (/url\s*=\s*['"]?([^'";\s]+)/i.exec(t.attrs.content || '') || [])[1])
    .map((u) => (u ? (resolve(u, base) || {}).href : null))
    .filter(Boolean);

  const metas = tags(clean, 'meta');
  const generator = (metas.find((t) => (t.attrs.name || '').toLowerCase() === 'generator') || {}).attrs;
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(clean);

  return {
    base,
    title: titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, ' ').trim().slice(0, 140) : null,
    scripts,
    links,
    stylesheets,
    frames,
    media,
    forms,
    refresh,
    generator: generator ? generator.content || null : null,
  };
}

module.exports = { readPage, attrs, resolve, decodeEntities };
