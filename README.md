# vaglio

A free, first-pass security check for code you ship, code you install, and websites you run.

*Vaglio* is Italian for a sieve, and for looking at something closely before you trust it.

**What it checks and how to run it, in one page: [amaraciuri.github.io/vaglio](https://amaraciuri.github.io/vaglio/)**

It comes in two parts:

- **A website check** (`vaglio site`, or the web page from `vaglio serve`): 37 checks on any site, from HTTPS and headers to injected malware, phishing lists and wallet drainers, a grade, and the fixes in order, with ready-to-paste configuration for your host.
- **A code check** (`vaglio scan`, `vaglio extensions`): runs on your machine, on folders, apps and browser extensions, and sends nothing anywhere.

The code check answers four questions:

1. **Is a wallet secret leaving the device?** Seed phrases or private keys placed in network requests, written to storage in clear, or printed to logs.
2. **Did someone leave keys in the code?** Seed phrases (checksum-verified), raw private keys, key files, service tokens, hardcoded credentials.
3. **What is this browser extension allowed to do?** Access to every site, clipboard, cookies, traffic interception, code loaded from outside the package.
4. **How far is this from post-quantum?** An inventory of the cryptography the code uses, and whether a server already accepts the hybrid post-quantum key exchange.

Both use fixed rules: no AI is needed, there is no account and no API key.

## Quick start

Requires Node.js 20 or newer (developed and tested on Node.js 22). No dependencies to install.

```sh
git clone https://github.com/Amaraciuri/vaglio.git
cd vaglio

node bin/vaglio.js scan ./my-project          # a folder of code
node bin/vaglio.js scan ./wallet.apk          # an app or extension package: .apk .ipa .crx .zip .xpi
node bin/vaglio.js extensions                 # every browser extension installed on this computer
node bin/vaglio.js domain example.org         # a server's TLS and post-quantum support
node bin/vaglio.js site example.org           # the full website check, in the terminal
npm start                                     # the web page, on http://localhost:8080
```

To type `vaglio` instead of `node bin/vaglio.js`, run `npm install -g .` inside the folder.

## The website check

It reads a site the way any visitor's browser does: up to 20 pages found from the home page and the sitemap (robots.txt is respected), the scripts those pages load from the site itself, and the public records of the domain. Nothing is submitted, guessed or attacked.

| Area | Checks |
| --- | --- |
| Connection | HTTPS, redirect from http://, trusted certificate, expiry, TLS 1.3, TLS 1.0/1.1 refused, post-quantum key exchange (X25519MLKEM768) |
| Headers | HSTS, Content-Security-Policy (judged on what it allows, not only on whether it is there), clickjacking protection, nosniff, Referrer-Policy, Permissions-Policy, version leaks |
| Cookies | Secure, HttpOnly and SameSite on session cookies |
| Page content | mixed content, forms posting over http://, CDN scripts without an integrity check |
| Code the pages load | Supabase service keys, cloud and payment keys, private keys and seed phrases in public JavaScript; libraries with published vulnerabilities, looked up in the [OSV](https://osv.dev) database |
| Domain and email | SPF, DMARC, DNSSEC, CAA, and subdomains (from certificate transparency logs) whose DNS points at a name that no longer exists |
| Malware and phishing | the site and every script, frame and link it loads checked against public phishing and malware lists; scripts from the polyfill.io network; signs of a hacked site (invisible frames, keyword-stuffed hidden links, obfuscated loaders, code after the page, hidden or conditional redirects); code hidden in a blockchain contract (EtherHiding); fake "verify you are human" pages that copy a command to the clipboard (ClickFix); address-swapping malware; card skimmers; in-browser miners; look-alike brand addresses |
| Wallet safety | which wallet connection stack the site uses (WalletConnect/Reown, wagmi, RainbowKit, Ledger Connect Kit, Solana adapter, ethers, viem and others); library versions published by attackers (Ledger Connect Kit Dec 2023, Solana web3.js, Lottie Player, the September 2025 npm packages); wallet code loaded from a CDN without a fixed version or integrity check; drainer patterns and reporting to Telegram or Discord; pages that ask for a recovery phrase; a dapp with no script-src policy |
| Domain registration | transfer lock, expiry, and a wallet-connecting site on a domain registered days ago (read from RDAP) |
| Owner checks (3) | Files that should be private, database tables anyone can read, and a harmless upload test |

**Owner checks.** Three more checks run only for the site's owner: files that should never be public (`.env`, the `.git` folder, `wp-config.php` backups, SQL dumps, backup archives, private keys, `.htpasswd`, debug logs and info pages, WordPress user listing); databases anyone can read (Supabase tables reachable with the public key in the site code, open Firebase Realtime Databases); and, when asked, an upload test. Each file is recognised by its content, not just by a 200 answer, so sites that answer every address with a page do not produce false alarms. Tables are asked only for their row count (a `HEAD` request), so no row is ever downloaded, and the report never contains file contents: only the names of the settings an exposed `.env` holds.

**Upload test** (`--upload`, owner only). For each form that already accepts files, vaglio uploads a few clearly-labelled, harmless probe files and checks what the server does with them: whether a script file runs, whether an uploaded HTML or SVG is served from your domain, whether the folder lists its files. The probe files do nothing when run except print a marker, so the test tells "executed" from "served as text" without any effect on the server. Everyone else gets a passive list of which forms accept uploads and what to check by hand.

On the web page, the owner proves the domain is theirs with a TXT record at `_vaglio.<domain>` (the page shows the exact value); add `?upload=1` for the upload test. On the command line, `vaglio site <address> --deep` runs the owner checks and `--upload` adds the upload test: use them only on sites you own or are allowed to test.

Each problem is reported once, however many pages share it, and the score counts fixes, not pages. Header fixes come as one block for the platform the site runs on (Apache/LiteSpeed, nginx, Cloudflare, Netlify, Vercel, Express), and missing DNS records come ready to add.

**Score.** 100 minus 35 per critical, 15 per high, 6 per medium and 2 per low problem (lows count for 10 at most). A is 90 or more, B 75, C 60, D 40. Any critical problem means F; any high problem caps the grade at C. Notes do not count.

**What leaves the server.** The requests a visitor's browser would make to the site; DNS lookups through dns.google (Cloudflare as fallback); one query to crt.sh (Cert Spotter as fallback) for subdomains; library names and versions to osv.dev; the domain to rdap.org; and the public phishing/malware lists, downloaded once a day and kept on disk (only domain names are compared against them — nothing about the scanned site is sent to the list publishers). If `ANTHROPIC_API_KEY` is set, the finding titles (never page content or anything found in the code) go to Claude for the summary paragraph.

Two optional services receive the host names being checked, so they run only when you set a free key: URLhaus (`VAGLIO_ABUSECH_KEY`, from [abuse.ch](https://auth.abuse.ch/)) and Google Safe Browsing (`VAGLIO_SAFE_BROWSING_KEY`).

**Phishing and malware lists used:** [MetaMask eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect), [ScamSniffer](https://github.com/scamsniffer/scam-database), [Polkadot{.js}](https://github.com/polkadot-js/phishing) and [OpenPhish](https://openphish.com). A single bad page on a shared host (Google Docs, GitHub, a `pages.dev` customer) never taints the whole platform, and an allowlist entry always wins.

### Watching a site over time

```sh
vaglio watch https://your-dapp.example --state watch.json --telegram <token:chat>
```

`watch` scans the site, compares the result with the last scan it saved, and exits non-zero (and alerts, if you gave it a `--webhook` or `--telegram`) when something worth waking up for changes: a new third-party script appears, the wallet connector or its version changes, a new serious finding shows up, the site lands on a blocklist, or the grade drops. Run it from cron or from GitHub Actions — a ready-made daily workflow is in [`.github/workflows/watch.example.yml`](.github/workflows/watch.example.yml). This is how most front-end attacks on crypto sites are caught: a script nobody added suddenly turns up.

### Running the web page

```sh
npm start                # or: node bin/vaglio.js serve --port 8080
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | 8080 | Port to listen on |
| `VAGLIO_DATA_DIR` | `./data` | Where reports are kept. Mount a volume here to keep them across deploys |
| `VAGLIO_MAX_PAGES` | 20 | Pages read per scan |
| `VAGLIO_RATE_LIMIT` | 6 | Scans per visitor per 10 minutes |
| `VAGLIO_CONCURRENT` | 3 | Scans running at once (others wait in line) |
| `VAGLIO_TRUST_PROXY` | off | Set to `1` behind a proxy so the visitor address comes from `X-Forwarded-For` |
| `VAGLIO_KEEP_DAYS` | 30 | Reports older than this are deleted |
| `VAGLIO_CACHE_SECONDS` | 60 | Reuse a scan of the same address started this recently. 0 turns it off |
| `ANTHROPIC_API_KEY` | none | Optional. Lets Claude write the summary paragraph. The grade never depends on it |
| `VAGLIO_AI_MODEL` | `claude-haiku-5-5` | Model for that paragraph |
| `VAGLIO_SECRET` | random, kept in the data folder | Used to derive each domain's verification value. Set it to keep values stable across fresh deploys |

A scan of the same address started within 60 seconds of another reuses its result (`VAGLIO_CACHE_SECONDS`), so double clicks and a shared link do not start many scans; the Scan again button always runs a fresh one. Each report has an unguessable link; reports are not listed anywhere. Every report also offers a small badge (`/badge/<report id>.svg`) with HTML and Markdown snippets, for owners who want to show their grade; it shows that report and its date, and links back to it.

### Deploying

The repository has a `Dockerfile` (Node.js 24, which ships OpenSSL 3.5 for the post-quantum test). On Railway: New project → Deploy from GitHub repo → this repository. Railway builds the Dockerfile and sets `PORT` itself. Add a volume mounted at `/app/data` so reports survive deploys. Any host that runs a container works the same way.

### Safety of a public scanner

A service that fetches any address it is given can be pointed at private networks. vaglio refuses anything that is not http or https on ports 80 and 443, refuses names like `localhost` and `.internal`, and checks every address a name resolves to inside the connection itself, on every redirect, so private, loopback, link-local and cloud metadata addresses are never reached. Visitors are rate limited, the number of running scans is capped, and responses are size- and time-limited. The page itself sends a strict Content-Security-Policy and inserts every value from a scanned site as text.

## The post-quantum board

`vaglio board` runs the outside-in TLS check on a list of sites and tells which ones already accept the hybrid post-quantum key exchange (`X25519MLKEM768`) that current browsers offer. The list shipped in `boards/finance.txt` covers crypto exchanges, wallets and DeFi front ends, payment companies and banks in the US, Europe, the UAE and South Africa.

```sh
node bin/vaglio.js board                         # the shipped list
node bin/vaglio.js board my-list.txt --out board.json
```

The web app shows the latest measurements at `/board`. It starts from the snapshot in `boards/finance.json` (first measured on 27 November 2026 from Dubai: 43 of 57 sites ready, every wallet, 9 of 16 banks) and measures again every 24 hours (`VAGLIO_BOARD_REFRESH_HOURS`, 0 to switch off; `VAGLIO_BOARD_FROM` to say where it runs). Only the public website of each company is checked, and large sites sit behind CDNs that can answer differently by region.

## What the code check works on

Anything made of files. It is not limited to blockchain projects.

| Target | What gets checked |
| --- | --- |
| Source code. JavaScript and TypeScript are covered best; Python, Go, Java, Kotlin, Swift and Dart partly | Secrets in code, wallet secrets near network calls, weak and quantum-vulnerable cryptography, servers contacted |
| Browser extensions, unpacked, as `.crx`/`.zip`, or installed | All of the above, plus permissions and remote code |
| Mobile apps (`.apk`, `.ipa`) | Readable strings inside compiled code: secret-named fields, embedded keys, servers contacted |
| A public server | Post-quantum key exchange, TLS versions, certificate |

Smart contracts are not analysed. Mature open-source analysers exist for that, and plugging one in is on the roadmap.

## How it finds things

Pattern matching and a little arithmetic. No model is involved, so results are the same every time and cost nothing to produce.

- **Seed phrases**: runs of 12 to 24 words from the BIP39 word list, confirmed with the BIP39 checksum. A phrase that passes is a working wallet seed.
- **Private keys**: PEM blocks, and 64-hex-character values assigned to something named like a key. Transaction hashes and curve constants are left alone.
- **Secrets leaving the device**: a value named like a wallet secret (`mnemonic`, `privateKey`, `p_key`, `seedPhrase`…) located inside or right next to a network call (`fetch`, `axios`, `XMLHttpRequest`, `WebSocket`, common mobile HTTP clients), a storage write, or a log line.
- **Keys inside web addresses**: `?apikey=…` style parameters with a real-looking value.
- **Addresses called directly**: web addresses written straight into a network call, listed apart from the long list of every server the code mentions.
- **Extensions**: read from `manifest.json` and from the pages and scripts in the package.
- **Cryptography inventory**: references to RSA, elliptic curves and Diffie-Hellman (to migrate one day), to ML-KEM, ML-DSA and SLH-DSA (post-quantum), and to MD5, SHA-1, DES, RC4 and ECB (weak today).
- **Server check**: a handful of TLS handshakes offering only the hybrid group `X25519MLKEM768` (and two siblings), then the default one. The server either accepts or refuses.

Secrets are never printed in full. Reports show the first few characters and where the secret is.

## Your code and other people's code

`vaglio scan <folder>` assumes the folder is yours. In that mode it honours a `.vaglioignore` file in the folder and softens behaviour findings in test and example folders.

Archives, installed extensions, and anything scanned with `--untrusted` are treated as someone else's code. There the scanned code cannot switch its own findings off: no ignore file, no softening of behaviour findings.

## Grades

| Grade | Meaning |
| --- | --- |
| A | Nothing at medium level or above |
| B | One or two things to look at |
| C | Three or more |
| D | At least one high finding |
| F | At least one critical finding |

Two adjustments keep the grade meaningful. Extension permissions, however many, weigh as one finding: they say what an extension could do, not that it does anything wrong. Findings in test and example folders are listed but do not move the grade.

For servers: A accepts the hybrid post-quantum key exchange, B has TLS 1.3 without it, C lacks TLS 1.3, F has a certificate problem.

## Use in CI

As a GitHub Action, with the results in the repository's Security tab:

```yaml
name: vaglio
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  vaglio:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Amaraciuri/vaglio@main
        with:
          path: .          # folder or archive to check
          fail-on: high    # critical, high, medium, low or never
```

Uploading to the Security tab needs code scanning, which GitHub offers on public repositories and with GitHub Advanced Security. Without it, set `upload-sarif: "false"` and read the job log.

Anywhere else, run the command directly. `--fail-on <level>` makes it exit with code 1 when anything at that level or worse is found, `--json` prints the full result, and `--sarif <file>` writes SARIF 2.1.0 for other security tools.

## Limits

Read these before relying on a result.

- It is a screening, not an audit. A clean result does not prove the code is safe.
- It works on names and distance, not on data flow. A secret renamed to `x` and sent three functions later is not seen. Code written to hide will hide.
- It reports places to look at. Some will be fine once read, for example a wallet that derives a key locally and then calls an unrelated API nearby.
- Compiled apps are checked only through the readable text inside them. That is enough to notice a field called `p_key` and the server next to it, not to follow what the app does.
- Encrypted or packed code is not unpacked.
- Behind a network that inspects TLS traffic (some offices do), `vaglio domain` measures that network's proxy, not the real server.
- The post-quantum handshake test needs a Node.js built with OpenSSL 3.5 or newer. Check with `node -p process.versions.openssl`. On older builds the test is skipped and the report says so.

## If you find a problem in someone else's software

Tell its authors privately first and give them time to fix it. Publishing a leak before it is closed puts the users you meant to protect at risk.

## Roadmap

- Download an extension by its store ID
- CBOM (CycloneDX) output alongside SARIF, so results plug into existing security tooling
- Follow values across functions for the JavaScript checks
- Plug-in point for smart-contract analysers
- Website check: a headless-browser layer to see scripts added at run time, and to serve a page as a phone visitor arriving from a search engine (to catch cloaked redirects)
- Cloud checks you run with your own read-only credentials: public buckets, who can read signing keys

## Development

```sh
npm test          # fixtures are generated at run time
npm run selfcheck # vaglio scans itself
npm run pages     # rebuilds the GitHub Pages site in docs/ from the real check list and board data
```

## License

MIT
