# vaglio

A free, offline, first-pass security check for code you ship and code you install.

*Vaglio* is Italian for a sieve, and for looking at something closely before you trust it.

It answers four questions:

1. **Is a wallet secret leaving the device?** Seed phrases or private keys placed in network requests, written to storage in clear, or printed to logs.
2. **Did someone leave keys in the code?** Seed phrases (checksum-verified), raw private keys, key files, service tokens, hardcoded credentials.
3. **What is this browser extension allowed to do?** Access to every site, clipboard, cookies, traffic interception, code loaded from outside the package.
4. **How far is this from post-quantum?** An inventory of the cryptography the code uses, and whether a server already accepts the hybrid post-quantum key exchange.

It runs on your machine, uses fixed rules (no AI, no account, no API key), and sends nothing anywhere.

## Quick start

Requires Node.js 20 or newer (developed and tested on Node.js 22). No dependencies to install.

```sh
git clone https://github.com/Amaraciuri/vaglio.git
cd vaglio

node bin/vaglio.js scan ./my-project          # a folder of code
node bin/vaglio.js scan ./wallet.apk          # an app or extension package: .apk .ipa .crx .zip .xpi
node bin/vaglio.js extensions                 # every browser extension installed on this computer
node bin/vaglio.js domain example.org         # a server, seen from the outside
```

To type `vaglio` instead of `node bin/vaglio.js`, run `npm install -g .` inside the folder.

## What it works on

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

```yaml
- uses: actions/checkout@v4
  with:
    repository: Amaraciuri/vaglio
    path: vaglio
- run: node vaglio/bin/vaglio.js scan . --fail-on high
```

`--fail-on <level>` makes the command exit with code 1 when anything at that level or worse is found. `--json` prints the full result for other tools.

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
- SARIF and CBOM (CycloneDX) output, so results plug into existing security tooling
- Follow values across functions for the JavaScript checks
- Plug-in point for smart-contract analysers
- Public scanner page and a nightly public table for the `domain` check
- Cloud checks you run with your own read-only credentials: public buckets, who can read signing keys

## Development

```sh
npm test          # fixtures are generated at run time
npm run selfcheck # vaglio scans itself
```

## License

MIT
