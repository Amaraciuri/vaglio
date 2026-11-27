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
  const frames = ['iframe', 'frame', 'embed', 'object']
    .flatMap((n) => tags(clean, n).map((t) => ({ url: (resolve(t.attrs.src || t.attrs.data, base) || {}).href, at: t.at })))
    .filter((f) => f.url);
  const media = ['img', 'audio', 'video', 'source']
    .flatMap((n) => tags(clean, n).map((t) => ({ url: (resolve(t.attrs.src, base) || {}).href, at: t.at })))
    .filter((f) => f.url);

  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)(?:<\/form\s*>|$)/gi;
  while ((m = formRe.exec(clean))) {
    const a = attrs(`<form${m[1]}>`);
    const action = a.action ? resolve(a.action, base) : resolve(base, base);
    forms.push({
      at: m.index,
      action: action ? action.href : null,
      method: (a.method || 'get').toLowerCase(),
      password: /<input\b[^>]*type\s*=\s*["']?password/i.test(m[2]),
    });
  }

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
    generator: generator ? generator.content || null : null,
  };
}

module.exports = { readPage, attrs, resolve, decodeEntities };
