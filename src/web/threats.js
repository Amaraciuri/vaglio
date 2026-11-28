'use strict';
// Page-level signs that a site was hacked or is used against its visitors, the wallet connection
// stack a dapp uses, look-alike addresses and domain registration safety. Pure functions: the scan
// in site.js fetches, these read.
const fs = require('node:fs');
const path = require('node:path');
const { domainToUnicode } = require('node:url');

// ---------- scripts from domains known to serve malware ----------
// The polyfill.io network (Funnull), 2024: the same operator ran these CDNs and served redirects to scam sites.
const BAD_SCRIPT_HOSTS = ['polyfill.io', 'polyfill.com', 'polyfill.cn', 'bootcss.com', 'bootcdn.net', 'staticfile.org', 'staticfile.net', 'unionadjs.com', 'xhsbpza.com', 'union.macoms.la', 'newcrbpc.com'];
const badScriptHost = (host) => BAD_SCRIPT_HOSTS.find((d) => host === d || host.endsWith(`.${d}`)) || null;

// ---------- hidden frames, hidden links, code after the page ----------
// Services that legitimately put invisible frames in pages (tag managers' noscript fallback, payments, captchas, sign-in).
const QUIET_FRAMES = /(^|\.)(googletagmanager\.com|google\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|youtube(-nocookie)?\.com|facebook\.com|stripe\.(com|network)|paypal\.com|braintreegateway\.com|hcaptcha\.com|recaptcha\.net|gstatic\.com|cloudflare\.com|bing\.com|linkedin\.com|tiktok\.com|snapchat\.com|pinterest\.com|criteo\.(com|net)|adnxs\.com|amazon-adsystem\.com|klaviyo\.com|hubspot\.com|hsforms\.(com|net)|intercom\.io|zendesk\.com|tawk\.to|crisp\.chat|cookiebot\.com|onetrust\.com|cookielaw\.org|yandex\.(ru|com)|vk\.com|apple\.com|twitter\.com|x\.com|hotjar\.com|clarity\.ms|wistia\.(com|net)|vimeo\.com|calendly\.com|shopify\.com|shop\.app|klarna\.com|adyen\.com|checkout\.com|magic\.link|privy\.io|walletconnect\.(com|org)|web3modal\.(com|org)|reown\.com|coinbase\.com|metamask\.io|moonpay\.com|transak\.com|ramp\.network|auth0\.com|okta\.com|clerk\.(com|dev)|matomo\.cloud|mouseflow\.com|livechatinc\.com|tidio\.co|drift\.com|segment\.(com|io)|mixpanel\.com|branch\.io|appsflyer\.com|adroll\.com|taboola\.com|outbrain\.com|quantserve\.com|scorecardresearch\.com)$/i;
const SPAM_WORDS = /\b(viagra|cialis|levitra|kamagra|casino|slot\s?gacor|slot online|judi bola|togel|bokep|poker online|sbobet|payday loans?|essay writing service|replica watches|escort service|keygen|cracked software|canadian pharmacy)\b/i;
// Domains that legitimately turn up in hidden navigation (mega-menus, mobile menus, social links,
// screen-reader landmarks): links to these never count towards spam injection.
const REPUTABLE_LINK = /(^|\.)(github\.com|gitlab\.com|bitbucket\.org|youtube\.com|youtu\.be|vimeo\.com|linkedin\.com|twitter\.com|x\.com|facebook\.com|instagram\.com|t\.me|telegram\.me|tiktok\.com|discord\.(com|gg)|medium\.com|dev\.to|npmjs\.com|google\.com|goo\.gl|maps\.app\.goo\.gl|apple\.com|apps\.apple\.com|play\.google\.com|wa\.me|whatsapp\.com|wikipedia\.org|mozilla\.org|w3\.org|creativecommons\.org|paypal\.(com|me)|calendly\.com|substack\.com|patreon\.com|producthunt\.com|reddit\.com|pinterest\.com|behance\.net|dribbble\.com|figma\.com|notion\.so|read\.cv)$/i;
const HIDDEN_STYLE = /display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top)\s*:\s*-\d{3,}px|font-size\s*:\s*0(?:px)?\s*(?:;|$)|(?:height|width)\s*:\s*0(?:px)?\s*;[^"']*overflow\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)/i;

function hostOf(u) {
  try {
    return new URL(u).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Hacked-site signs in one page's markup. sameSite(host) says whether a host belongs to the site.
 */
function pageSigns(page, sameSite) {
  const out = [];
  const html = page.html;
  const info = page.info;
  for (const f of info.frames || []) {
    if (!f.hidden) continue;
    const h = hostOf(f.url);
    if (!h || sameSite(h) || QUIET_FRAMES.test(h)) continue;
    out.push({ id: 'hidden-iframe', evidence: f.url });
  }
  // Blocks styled to be invisible that hold links to other sites (SEO spam injected into hacked sites).
  const blockRe = /<(div|span|p|section|ul|font)\b([^>]*)>([\s\S]{0,4000}?)<\/\1>/gi;
  let m;
  const cleanHtml = html.replace(/<!--[\s\S]*?-->/g, '').replace(/<(script|style|noscript|template)\b[\s\S]*?<\/\1>/gi, '');
  while ((m = blockRe.exec(cleanHtml))) {
    const style = (/\bstyle\s*=\s*["']([^"']*)["']/i.exec(m[2]) || [])[1] || '';
    if (!HIDDEN_STYLE.test(style) && !/\bhidden\b(?!-)/i.test(m[2].replace(/class\s*=\s*["'][^"']*["']/gi, ''))) continue;
    const text = m[3].replace(/<[^>]+>/g, ' ');
    const extLinks = [...m[3].matchAll(/<a\b[^>]*href\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi)].map((x) => x[1]).filter((u) => {
      const h = hostOf(u);
      return h && !sameSite(h);
    });
    // Injected SEO spam is hidden links with keyword-stuffed anchor text (its whole purpose is to
    // rank those keywords). A handful of links to the owner's own projects or to well-known sites is
    // ordinary hidden navigation — a "my other projects" menu, a mobile menu, social links — so link
    // count alone is not enough. Keyword anchor text is the real tell; a very large number of distinct
    // off-site domains is a weaker backstop, set high so normal menus and link hubs never trip it.
    const suspectDomains = new Set(extLinks.map((u) => registrable(hostOf(u))).filter((d) => d && !REPUTABLE_LINK.test(d)));
    const spammy = SPAM_WORDS.test(text) && extLinks.length > 0;
    if (spammy || suspectDomains.size >= 10) {
      const example = extLinks.find((u) => suspectDomains.has(registrable(hostOf(u)))) || extLinks[0];
      out.push({ id: 'spam-links', evidence: `${extLinks.length} hidden link${extLinks.length === 1 ? '' : 's'}${suspectDomains.size ? ` to ${suspectDomains.size} other site${suspectDomains.size === 1 ? '' : 's'}` : ''}, for example ${example}`, severity: spammy ? 'high' : 'medium' });
      break;
    }
  }
  // Scripts after the end of the document are a classic sign of injected code.
  const end = html.search(/<\/html\s*>/i);
  if (end >= 0) {
    const tail = html.slice(end);
    const tailScript = /<script\b[^>]*?(?:src\s*=\s*["']?([^"'\s>]+))?[^>]*>/i.exec(tail);
    if (tailScript && tail.length - tailScript.index < 200000) out.push({ id: 'code-after-html', evidence: tailScript[1] || tail.slice(tailScript.index, tailScript.index + 120) });
  }
  // No real website ever asks for a wallet's recovery phrase or private key.
  const SEED = /\b(?:recovery|seed|secret|mnemonic|backup|wallet)\s*(?:phrase|words)\b|\bprivate\s*key\b|\b(?:12|24)[\s-]*words?\b|\bmnemonic\b/i;
  for (const f of info.forms || []) {
    const inputs = f.fields.filter((x) => ['text', 'textarea', 'password'].includes(x.type));
    const named = inputs.some((x) => SEED.test(`${x.name || ''} ${x.placeholder || ''}`.replace(/[_-]/g, ' ')));
    if ((SEED.test(f.text) || named) && (inputs.length >= 12 || named || f.fields.some((x) => x.type === 'textarea'))) {
      out.push({ id: 'seed-phrase-form', evidence: `A form with ${inputs.length} field${inputs.length === 1 ? '' : 's'}${f.action ? ` that sends to ${f.action}` : ''}` });
      break;
    }
  }
  // A meta refresh to another site sends every visitor away.
  for (const r of info.refresh || []) {
    const h = hostOf(r);
    if (h && !sameSite(h)) out.push({ id: 'external-refresh', evidence: r });
  }
  for (const s of info.scripts || []) {
    if (!s.inline) continue;
    const code = s.inline;
    // Packed or decoded-and-run code inside the page itself.
    const packed = /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)|eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(|document\.write\s*\(\s*unescape\s*\(|\[\s*["']\\x[0-9a-f]{2}/i.test(code);
    if (packed) {
      const injects = /createElement\(\s*["'`]script|\.src\s*=|location(?:\.href)?\s*=|location\.replace\(/.test(code);
      out.push({ id: injects ? 'obfuscated-loader' : 'obfuscated-inline', evidence: code.trim().slice(0, 160) });
    }
    // Redirects that only happen for some visitors (from search engines, on phones).
    const redirect = /(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["'`](https?:\/\/[^"'`]+)|location\.replace\(\s*["'`](https?:\/\/[^"'`]+)/.exec(code);
    if (redirect) {
      const target = redirect[1] || redirect[2];
      const h = hostOf(target);
      if (h && !sameSite(h) && /document\.referrer|navigator\.userAgent|\/(?:android|iphone|mobile)/i.test(code)) out.push({ id: 'conditional-redirect', evidence: target });
    }
  }
  return out;
}

// ---------- wallet connection stack ----------
const WALLET_LIBS = [
  { id: 'walletconnect', names: /^@walletconnect\//, name: 'WalletConnect', pkg: '@walletconnect/sign-client', re: /@walletconnect\/|relay\.walletconnect\.(?:com|org)|verify\.walletconnect\.(?:com|org)/ },
  { id: 'reown', names: /^@(?:reown|web3modal)\//, name: 'Reown AppKit (Web3Modal)', pkg: '@reown/appkit', re: /@reown\/appkit|@web3modal\/|api\.web3modal\.(?:org|com)|<w3m-|w3m-modal|appkit-modal/ },
  { id: 'wagmi', names: /^(?:wagmi|@wagmi\/[\w.-]+)$/, name: 'wagmi', pkg: 'wagmi', re: /@wagmi\/core|wagmi\.store|wagmi@\d|\bWagmiProvider\b|wagmi\.recentConnectorId/ },
  { id: 'rainbowkit', names: /^@rainbow-me\/rainbowkit/, name: 'RainbowKit', pkg: '@rainbow-me/rainbowkit', re: /@rainbow-me\/rainbowkit|\bdata-rk\b|rainbowkit/i },
  { id: 'connectkit', names: /^connectkit$/, name: 'ConnectKit', pkg: 'connectkit', re: /\bconnectkit\b(?![-.]loader)|family\.co\/connectkit/i },
  { id: 'ledger', names: /^@ledgerhq\/connect-kit/, name: 'Ledger Connect Kit', pkg: '@ledgerhq/connect-kit', re: /@ledgerhq\/connect-kit|connect-kit-loader/ },
  { id: 'solana-adapter', names: /^@solana\/wallet-adapter/, name: 'Solana wallet adapter', pkg: '@solana/wallet-adapter-base', re: /@solana\/wallet-adapter|WalletAdapterNetwork|wallet-adapter-react/ },
  { id: 'solana-web3', names: /^@solana\/web3\.js$/, name: 'Solana web3.js', pkg: '@solana/web3.js', re: /@solana\/web3\.js|api\.mainnet-beta\.solana\.com|SystemProgram\.transfer/ },
  { id: 'ethers', names: /^ethers$/, name: 'ethers', pkg: 'ethers', re: /ethers\/[56]\.\d+\.\d+|\bethers\.(?:providers|BrowserProvider|Contract|utils)\b|ethers@\d/ },
  { id: 'web3js', names: /^web3$/, name: 'web3.js', pkg: 'web3', re: /\bWeb3\.givenProvider\b|web3-eth-contract|web3@\d/ },
  { id: 'viem', names: /^viem$/, name: 'viem', pkg: 'viem', re: /viem@\d|viem\.sh\/docs/ },
  { id: 'thirdweb', names: /^(?:thirdweb|@thirdweb-dev\/[\w.-]+)$/, name: 'thirdweb', pkg: 'thirdweb', re: /@thirdweb-dev\/|embedded-wallet\.thirdweb\.com|thirdweb\.com\/sdk/ },
  { id: 'dynamic', names: /^@dynamic-labs\//, name: 'Dynamic', pkg: '@dynamic-labs/sdk-react-core', re: /@dynamic-labs\/|app\.dynamicauth\.com/ },
  { id: 'privy', names: /^@privy-io\//, name: 'Privy', pkg: '@privy-io/react-auth', re: /auth\.privy\.io|@privy-io\// },
  { id: 'coinbase', names: /^@coinbase\/wallet-sdk/, name: 'Coinbase Wallet SDK', pkg: '@coinbase/wallet-sdk', re: /@coinbase\/wallet-sdk|keys\.coinbase\.com|CoinbaseWalletSDK/ },
  { id: 'metamask-sdk', names: /^@metamask\/sdk/, name: 'MetaMask SDK', pkg: '@metamask/sdk', re: /@metamask\/sdk|MetaMaskSDK/ },
  { id: 'tonconnect', names: /^@tonconnect\//, name: 'TON Connect', pkg: '@tonconnect/ui', re: /@tonconnect\/|tonconnect-manifest|TonConnectUI/ },
  { id: 'injected', name: 'Browser wallet (window.ethereum)', re: /eth_requestAccounts|window\.ethereum\b/ },
  { id: 'solana-injected', name: 'Browser wallet (window.solana)', re: /window\.(?:phantom|solana)\b/ },
];
const PUBLIC_CDN = /^(cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|esm\.sh|cdn\.skypack\.dev|ga\.jspm\.io|esm\.run)$/i;
const VERSION = /^\d+\.\d+\.\d+(?:-[\w.]+)?$/;

// From a CDN address: package name and the version requested (null when the CDN picks one).
function cdnPackage(u) {
  let url;
  try {
    url = new URL(u);
  } catch {
    return null;
  }
  if (!PUBLIC_CDN.test(url.hostname)) return null;
  const p = decodeURIComponent(url.pathname);
  let m;
  if (url.hostname === 'cdn.jsdelivr.net') m = /^\/npm\/((?:@[\w.-]+\/)?[\w.-]+)(?:@([^/]+))?/.exec(p);
  else if (url.hostname === 'cdnjs.cloudflare.com') {
    m = /^\/ajax\/libs\/([\w.-]+)\/([^/]+)\//.exec(p);
    return m ? { name: m[1], requested: m[2], pinned: VERSION.test(m[2]), cdn: url.hostname } : null;
  } else m = /^\/(?:v\d+\/)?((?:@[\w.-]+\/)?[\w.-]+)(?:@([^/?]+))?/.exec(p);
  if (!m) return null;
  return { name: m[1], requested: m[2] || null, pinned: !!m[2] && VERSION.test(m[2]), cdn: url.hostname };
}

/**
 * texts: [{ url, text, external: boolean }], scripts: [{ url, integrity }]
 * Returns { stack: [{ id, name, pkg, version, how, where }], runtimeLoads: [...] }
 */
function walletStack(texts, scripts) {
  const found = new Map();
  const note = (lib, how, where, version = null) => {
    const e = found.get(lib.id) || { id: lib.id, name: lib.name, pkg: lib.pkg || null, version: null, how: new Set(), where: new Set() };
    e.how.add(how);
    if (where && e.where.size < 3) e.where.add(where);
    if (version && !e.version) e.version = version;
    found.set(lib.id, e);
  };
  const runtimeLoads = [];
  for (const s of scripts) {
    const c = cdnPackage(s.url);
    const lib = c && WALLET_LIBS.find((l) => l.names && l.names.test(c.name));
    if (lib) note(lib, c.pinned ? (s.integrity ? 'cdn-pinned-sri' : 'cdn-pinned') : 'cdn-floating', s.url, c.pinned ? c.requested : null);
  }
  for (const { url, text } of texts) {
    for (const lib of WALLET_LIBS) {
      if (!lib.re.test(text)) continue;
      let version = null;
      if (lib.pkg) {
        const esc = lib.pkg.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
        const v = new RegExp(`["'\`/]${esc}@(\\d+\\.\\d+\\.\\d+)(?![\\w.-]*\\d)["'\`/]`).exec(text);
        if (v) version = v[1];
        if (!version && lib.id === 'ethers') version = (/ethers\/(5\.\d+\.\d+)/.exec(text) || [])[1] || null;
      }
      note(lib, 'bundled', url, version);
    }
    // Code that downloads wallet code from a CDN at run time, at whatever version is newest
    // (how the Ledger Connect Kit drainer reached thousands of dapps in December 2023).
    for (const m of text.matchAll(/https:\/\/(?:cdn\.jsdelivr\.net\/npm|unpkg\.com)\/((?:@[\w.-]+\/)?[\w.-]+)(@[\w.^~-]+)?(?=[/"'`?])/g)) {
      const lib = WALLET_LIBS.find((l) => l.names && l.names.test(m[1]));
      if (lib && !(m[2] && VERSION.test(m[2].slice(1)))) runtimeLoads.push({ lib: lib.name, url: m[0], where: url });
    }
  }
  return {
    stack: [...found.values()].map((e) => ({ ...e, how: [...e.how], where: [...e.where] })),
    runtimeLoads: runtimeLoads.slice(0, 5),
  };
}

// Any script from a public CDN without a fixed version: the CDN serves whatever was published last.
function floatingCdnScripts(scripts) {
  const out = [];
  for (const s of scripts) {
    const c = cdnPackage(s.url);
    if (c && !c.pinned) out.push({ url: s.url, name: c.name, requested: c.requested });
  }
  return out;
}

// ---------- look-alike addresses ----------
const MULTI_SUFFIX = /\.(?:co|com|net|org|gov|edu|ac|or|ne|go)\.(?:uk|za|au|jp|nz|br|in|kr|il|th|id|my|sg|tr|mx|ar|ae|sa|eg|ng|ke|pk|ph|vn|tw|hk|cn)$/i;
function registrable(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  const labels = h.split('.');
  if (labels.length <= 2) return h;
  return labels.slice(MULTI_SUFFIX.test(h) ? -3 : -2).join('.');
}
const labelOf = (domain) => registrable(domain).split('.')[0];

const CRYPTO_BRANDS = [
  'metamask.io', 'uniswap.org', 'opensea.io', 'pancakeswap.finance', 'aave.com', 'lido.fi', 'curve.fi', 'sushi.com', '1inch.io', 'phantom.app',
  'ledger.com', 'trezor.io', 'trustwallet.com', 'coinbase.com', 'binance.com', 'kraken.com', 'blockchain.com', 'etherscan.io', 'bscscan.com',
  'solscan.io', 'arbitrum.io', 'optimism.io', 'polygon.technology', 'solana.com', 'jup.ag', 'raydium.io', 'magiceden.io', 'blur.io', 'rabby.io',
  'safe.global', 'walletconnect.com', 'reown.com', 'exodus.com', 'myetherwallet.com', 'revoke.cash', 'debank.com', 'zapper.xyz', 'layerzero.network',
  'eigenlayer.xyz', 'hyperliquid.xyz', 'pump.fun', 'tonkeeper.com', 'okx.com', 'bybit.com', 'kucoin.com', 'gemini.com', 'crypto.com', 'bitget.com',
  'paypal.com', 'stripe.com', 'wise.com', 'revolut.com', 'stargate.finance', 'compound.finance', 'makerdao.com', 'sky.money', 'ens.domains',
  'chainlist.org', 'zksync.io', 'starknet.io', 'base.org', 'linea.build', 'blast.io', 'manta.network', 'celestia.org', 'sui.io', 'aptoslabs.com',
];
let brandCache = null;
function brands(extra = []) {
  if (!brandCache) {
    const list = new Set(CRYPTO_BRANDS);
    try {
      const board = fs.readFileSync(path.join(__dirname, '..', '..', 'boards', 'finance.txt'), 'utf8');
      for (const line of board.split('\n')) {
        const d = (line.split('|')[2] || '').trim().toLowerCase();
        if (d) list.add(registrable(d));
      }
    } catch {
      /* list not shipped */
    }
    brandCache = [...list];
  }
  return [...new Set([...brandCache, ...extra.map(registrable)])];
}

// Characters that look like Latin letters, and digit swaps.
const CONFUSABLE = { а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ԁ: 'd', ɡ: 'g', ո: 'n', ս: 'u', ѕ: 's', ⅼ: 'l', ӏ: 'l', ɩ: 'i', ν: 'v', ο: 'o', α: 'a', ε: 'e', κ: 'k', τ: 't', ι: 'i', ρ: 'p', ω: 'w', ä: 'a', á: 'a', à: 'a', â: 'a', ã: 'a', å: 'a', ë: 'e', é: 'e', è: 'e', ê: 'e', ï: 'i', í: 'i', ì: 'i', î: 'i', ö: 'o', ó: 'o', ò: 'o', ô: 'o', õ: 'o', ü: 'u', ú: 'u', ù: 'u', û: 'u', ñ: 'n', ç: 'c', ý: 'y', ÿ: 'y' };
function skeleton(label) {
  return [...label].map((ch) => CONFUSABLE[ch] || ch).join('').replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
}
function levenshtein(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let k = 1; k <= b.length; k++) {
      const tmp = prev[k];
      prev[k] = Math.min(prev[k] + 1, prev[k - 1] + 1, diag + (a[i - 1] === b[k - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length];
}
const LURE_WORDS = /^(?:airdrops?|claims?|rewards?|connect|wallets?|verify|verification|support|secure|security|login|signin|official|dapps?|bonus|giveaway|drops?|migrat\w*|sync|restore|validat\w*|recover\w*|unlock|staking|stake|mint|bridge|swap|portal|help|desk|refund|kyc|event|launch|presale|whitelist|allowlist|rectify|fix|update|upgrade|app|io|web|online|pro|token|nft|defi)$/;

/**
 * Whether host looks like one of the brands without being it. Returns { brand, how } or null.
 */
function lookalike(host, extraBrands = []) {
  const site = registrable(host);
  const unicode = domainToUnicode(site) || site;
  const label = unicode.split('.')[0];
  for (const brand of brands(extraBrands)) {
    const bl = labelOf(brand);
    if (site === brand || host === brand || String(host).endsWith(`.${brand}`)) return null;
    if (bl.length < 4) continue;
    const sk = skeleton(label);
    if (label !== bl && sk === bl) return { brand, how: label !== unicode.split('.')[0] || /[^\x00-\x7f]/.test(label) ? 'look-alike characters' : 'swapped characters', level: 'strong' };
    if (bl.length >= 6 && label !== bl && levenshtein(label, bl) === 1) return { brand, how: 'one letter different', level: 'strong' };
    if (bl.length >= 5 && label.includes(bl) && label !== bl) {
      const rest = label.split(bl).join('-').split('-').filter(Boolean);
      if (rest.length && rest.every((w) => LURE_WORDS.test(w))) return { brand, how: `the name ${bl} plus "${rest.join('-')}"`, level: 'strong' };
    }
    if (label === bl && bl.length >= 6) return { brand, how: 'the same name with another ending', level: 'weak' };
  }
  return null;
}

// ---------- domain registration (RDAP) ----------
function rdapInfo(j) {
  if (!j || typeof j !== 'object') return null;
  const statuses = (j.status || []).map((s) => String(s).toLowerCase());
  const ev = (name) => ((j.events || []).find((e) => String(e.eventAction).toLowerCase() === name) || {}).eventDate || null;
  const registrar = ((j.entities || []).find((e) => (e.roles || []).includes('registrar')) || {}).vcardArray;
  let registrarName = null;
  if (Array.isArray(registrar) && Array.isArray(registrar[1])) {
    const fn = registrar[1].find((x) => x[0] === 'fn');
    if (fn) registrarName = String(fn[3]);
  }
  return {
    locked: statuses.some((s) => /transfer prohibited/.test(s)),
    statuses,
    registered: ev('registration'),
    expires: ev('expiration'),
    registrar: registrarName,
  };
}

module.exports = { pageSigns, walletStack, floatingCdnScripts, cdnPackage, lookalike, registrable, rdapInfo, badScriptHost, levenshtein, skeleton, WALLET_LIBS, BAD_SCRIPT_HOSTS };
