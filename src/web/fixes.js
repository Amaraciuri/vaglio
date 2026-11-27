'use strict';
// Ready-to-paste configuration for the fixes, in the format of the platform the site runs on.

const HEADER_VALUES = {
  hsts: ['Strict-Transport-Security', 'max-age=31536000'],
  framing: ['X-Frame-Options', 'SAMEORIGIN'],
  nosniff: ['X-Content-Type-Options', 'nosniff'],
  referrer: ['Referrer-Policy', 'strict-origin-when-cross-origin'],
  permissions: ['Permissions-Policy', 'camera=(), microphone=(), geolocation=()'],
};

const FORMATS = {
  apache: {
    label: 'Apache, LiteSpeed, most shared hosting',
    file: '.htaccess (in the site root)',
    render: (hs) => ['<IfModule mod_headers.c>', ...hs.map(([k, v]) => `  Header always set ${k} "${v}"`), '</IfModule>'].join('\n'),
  },
  nginx: {
    label: 'nginx',
    file: 'server { … } block',
    render: (hs) => hs.map(([k, v]) => `add_header ${k} "${v}" always;`).join('\n'),
  },
  headersFile: {
    label: 'Netlify, Cloudflare Pages',
    file: '_headers (in the folder you publish)',
    render: (hs) => ['/*', ...hs.map(([k, v]) => `  ${k}: ${v}`)].join('\n'),
  },
  vercel: {
    label: 'Vercel',
    file: 'vercel.json',
    render: (hs) =>
      JSON.stringify({ headers: [{ source: '/(.*)', headers: hs.map(([key, value]) => ({ key, value })) }] }, null, 2),
  },
  express: {
    label: 'Node.js / Express',
    file: 'your server code, before the routes',
    render: (hs) => ['app.use((req, res, next) => {', ...hs.map(([k, v]) => `  res.setHeader('${k}', '${v}');`), '  next();', '});'].join('\n'),
  },
  cloudflare: {
    label: 'Cloudflare (sites behind the Cloudflare proxy)',
    file: 'Rules › Transform Rules › Modify Response Header › Set static',
    render: (hs) => hs.map(([k, v]) => `${k} = ${v}`).join('\n'),
  },
};

const PREFERRED = {
  Hostinger: 'apache', LiteSpeed: 'apache', Apache: 'apache', nginx: 'nginx', Netlify: 'headersFile',
  Vercel: 'vercel', Express: 'express', Railway: 'express', Render: 'express', 'Fly.io': 'express', Cloudflare: 'cloudflare',
};

function headerFixes(missingKeys, hosting, apps = []) {
  const hs = Object.keys(HEADER_VALUES).filter((k) => missingKeys.has(k)).map((k) => HEADER_VALUES[k]);
  if (!hs.length) return null;
  let preferred = PREFERRED[hosting] || null;
  if (!preferred && apps.includes('WordPress')) preferred = 'apache';
  const order = [preferred, 'apache', 'nginx', 'cloudflare', 'headersFile', 'vercel', 'express'].filter((x, i, a) => x && a.indexOf(x) === i);
  return {
    preferred,
    note: missingKeys.has('hsts')
      ? 'Strict-Transport-Security is set without includeSubDomains. Add it only once every subdomain works on HTTPS.'
      : null,
    formats: order.map((id) => ({ id, label: FORMATS[id].label, file: FORMATS[id].file, code: FORMATS[id].render(hs) })),
  };
}

function dnsFixes(apex, state) {
  const out = {};
  if (state.spf === 'missing') {
    out.spf = state.mx
      ? { record: `${apex}  TXT`, value: 'v=spf1 include:<your mail provider> ~all', note: 'Your email provider\'s help pages give the exact include: value.' }
      : { record: `${apex}  TXT`, value: 'v=spf1 -all', note: 'The domain receives no email, so this says no server may send email for it.' };
  }
  if (state.dmarc === 'missing') {
    out.dmarc = { record: `_dmarc.${apex}  TXT`, value: `v=DMARC1; p=none; rua=mailto:<an address you read>@${apex}`, note: 'Start with p=none to receive reports, then move to p=quarantine once only your own servers appear in them.' };
  }
  if (state.caa === 'missing' && state.issuer) {
    out.caa = { record: `${apex}  CAA`, value: `0 issue "${state.issuer}"`, note: 'Lets only your current certificate authority issue certificates for the domain.' };
  }
  return out;
}

// CAA uses the authority's domain, not its display name.
const CA_DOMAINS = [
  [/let'?s encrypt/i, 'letsencrypt.org'], [/google trust/i, 'pki.goog'], [/digicert/i, 'digicert.com'], [/sectigo|comodo/i, 'sectigo.com'],
  [/globalsign/i, 'globalsign.com'], [/ssl corp/i, 'ssl.com'], [/zerossl/i, 'sectigo.com'], [/amazon/i, 'amazon.com'], [/godaddy/i, 'godaddy.com'], [/ssl\.com/i, 'ssl.com'],
];
const caDomain = (issuer) => (CA_DOMAINS.find(([re]) => re.test(issuer || '')) || [])[1] || null;

module.exports = { headerFixes, dnsFixes, caDomain, HEADER_VALUES };
