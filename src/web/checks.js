'use strict';
// The individual checks of the site scanner. Each one looks only at what any visitor's browser
// receives: response headers, cookies, page markup and the scripts the pages load.

// ---------- catalogue: one entry per thing to fix ----------
// check: which hole of the sieve this belongs to. The same entry is used however many pages it affects.
const ISSUES = {
  'no-https': { check: 'https', severity: 'high', title: 'The site is served without HTTPS', detail: 'Pages travel in clear text: anyone on the same network can read or change them, including forms and logins.', fix: 'Install a certificate (most hosts offer a free one) and send every visitor to https://.' },
  'http-no-redirect': { check: 'redirect', severity: 'high', title: 'The http:// version does not redirect to https://', detail: 'Visitors who type the address or follow an old link stay on an unencrypted page.', fix: 'Add a permanent (301) redirect from http:// to https:// at your host or CDN.' },
  'cert-untrusted': { check: 'cert', severity: 'critical', title: 'The certificate is not trusted', detail: 'Browsers show a warning or refuse to open the site, and visitors cannot tell your server from an impostor.', fix: 'Install a valid certificate for this exact name, including the full chain.' },
  'cert-expiring': { check: 'cert-expiry', severity: 'medium', title: 'The certificate expires soon', detail: 'When it expires, browsers block the site.', fix: 'Renew it and make sure renewal is automatic.' },
  'no-tls13': { check: 'tls13', severity: 'medium', title: 'TLS 1.3 is not supported', detail: 'TLS 1.3 is faster and removes older weak options. The post-quantum key exchange also needs it.', fix: 'Enable TLS 1.3 on the server or on the CDN in front of it.' },
  'legacy-tls': { check: 'legacy-tls', severity: 'medium', title: 'Retired TLS versions (1.0 or 1.1) are still accepted', detail: 'These versions have known weaknesses and browsers no longer use them. Leaving them on only helps attackers downgrade connections.', fix: 'Set the minimum TLS version to 1.2 at your host or CDN.' },
  'no-pq': { check: 'pq', severity: 'medium', title: 'No post-quantum key exchange', detail: 'Connections are protected with classical cryptography only. Traffic recorded today could be decrypted later, once that cryptography is broken.', fix: 'Serve the site through a CDN that already offers the hybrid group X25519MLKEM768, or update your TLS software (OpenSSL 3.5 or newer) and enable it.' },

  'hsts-missing': { check: 'hsts', severity: 'medium', fixKey: 'hsts', title: 'HTTPS is not enforced (no HSTS header)', detail: 'Without Strict-Transport-Security, the first visit can be forced onto plain http:// by someone on the network, even though the site redirects.', fix: 'Add the Strict-Transport-Security header. Add includeSubDomains only once every subdomain works on HTTPS.' },
  'hsts-short': { check: 'hsts', severity: 'low', fixKey: 'hsts', title: 'HSTS is set for a short time', detail: 'A max-age under six months gives little protection between visits.', fix: 'Raise max-age to 31536000 (one year).' },
  'csp-missing': { check: 'csp', severity: 'medium', title: 'No Content-Security-Policy', detail: 'If an attacker manages to inject a script into a page (cross-site scripting), nothing tells the browser to refuse it.', fix: 'Add a Content-Security-Policy that lists where scripts may come from. Start with Content-Security-Policy-Report-Only so nothing breaks while you tune it.' },
  'csp-no-scripts': { check: 'csp', severity: 'medium', title: 'The Content-Security-Policy does not restrict scripts', detail: 'A policy is present, but it has no script-src or default-src rule, so it gives no protection against injected scripts.', fix: 'Add a script-src (or default-src) rule listing your own domain and the services you load scripts from. Test it with Content-Security-Policy-Report-Only first.' },
  'csp-weak-scripts': { check: 'csp', severity: 'low', title: 'The Content-Security-Policy still allows inline or any-site scripts', detail: "'unsafe-inline', * or https: in the script rule lets most injected scripts run anyway.", fix: "Replace 'unsafe-inline' with nonces or hashes, and list specific domains instead of wildcards." },
  'csp-report-only': { check: 'csp', severity: 'low', title: 'The Content-Security-Policy only reports, it does not block', detail: 'Report-only mode is for testing. Violations are reported but still allowed.', fix: 'Once the reports are clean, send the same policy as Content-Security-Policy.' },
  clickjacking: { check: 'framing', severity: 'medium', fixKey: 'framing', title: 'Other sites can embed your pages (clickjacking)', detail: 'A hostile page can load yours inside an invisible frame and trick visitors into clicking buttons on it.', fix: "Add X-Frame-Options: SAMEORIGIN, or frame-ancestors 'self' in your Content-Security-Policy." },
  'nosniff-missing': { check: 'nosniff', severity: 'low', fixKey: 'nosniff', title: 'X-Content-Type-Options is missing', detail: 'Browsers may guess file types, which can turn an uploaded file into a script.', fix: 'Add X-Content-Type-Options: nosniff.' },
  'referrer-missing': { check: 'referrer', severity: 'info', fixKey: 'referrer', title: 'No Referrer-Policy', detail: 'Modern browsers already default to a safe policy, so this is minor. Setting it makes the behaviour the same everywhere.', fix: 'Add Referrer-Policy: strict-origin-when-cross-origin.' },
  'permissions-missing': { check: 'permissions', severity: 'info', fixKey: 'permissions', title: 'No Permissions-Policy', detail: 'The header lets you switch off browser features you do not use (camera, microphone, location), so embedded content cannot request them.', fix: 'Add Permissions-Policy with the features you do not need set to ().' },
  'server-version': { check: 'banner', severity: 'low', title: 'Server software version is disclosed', detail: 'The exact version makes it easy to look up known vulnerabilities for it.', fix: 'Hide version numbers in the Server and X-Powered-By headers (for example ServerTokens Prod on Apache, server_tokens off on nginx).' },
  'powered-by': { check: 'banner', severity: 'info', title: 'X-Powered-By reveals the technology used', detail: 'Not a problem on its own, but it is free information for anyone mapping the site.', fix: 'Remove the X-Powered-By header.' },
  'cms-version': { check: 'banner', severity: 'low', title: 'The CMS version is shown in the page', detail: 'The generator tag tells everyone which version you run, and so which known vulnerabilities to try.', fix: 'Keep the CMS updated, and remove the generator tag (on WordPress a small plugin or one line in the theme does it).' },

  'cookie-no-secure': { check: 'cookies', severity: 'medium', title: 'Cookies are set without the Secure flag', detail: 'Without Secure, the browser also sends these cookies over plain http://, where they can be read.', fix: 'Add the Secure attribute to these cookies.' },
  'cookie-no-httponly': { check: 'cookies-httponly', severity: 'medium', title: 'Session cookies can be read by page scripts (no HttpOnly)', detail: 'If a script is ever injected, it can steal these cookies and take over the session.', fix: 'Add the HttpOnly attribute to session cookies.' },
  'cookie-no-samesite': { check: 'cookies-httponly', severity: 'low', title: 'Session cookies have no SameSite attribute', detail: 'Browsers apply a default, but it differs between browsers. Setting it explicitly helps against cross-site request forgery.', fix: 'Add SameSite=Lax (or Strict) to session cookies.' },

  'mixed-active': { check: 'mixed', severity: 'medium', title: 'HTTPS pages load scripts, styles or frames over http://', detail: 'Browsers block most of these, which breaks the page; any that load can be replaced by someone on the network.', fix: 'Change these addresses to https://.' },
  'mixed-passive': { check: 'mixed', severity: 'low', title: 'HTTPS pages load images or media over http://', detail: 'These can be swapped or tracked on the network, and the browser marks the page as not fully secure.', fix: 'Change these addresses to https://.' },
  'form-insecure': { check: 'forms', severity: 'high', title: 'A form sends its data over http://', detail: 'Whatever visitors type in this form travels unencrypted.', fix: 'Point the form action to an https:// address.' },
  'password-over-http': { check: 'forms', severity: 'high', title: 'A password field is on a page served without HTTPS', detail: 'Passwords typed here can be read on the network.', fix: 'Serve the whole site over HTTPS.' },
  'sri-missing': { check: 'sri', severity: 'low', title: 'Scripts from public CDNs are loaded without an integrity check', detail: 'If the CDN copy is ever altered, the altered script runs on your site with full access.', fix: 'Add integrity="sha384-…" and crossorigin="anonymous" to these script tags (the CDN page usually gives the exact tag).' },

  'exposed-service-key': { check: 'service-keys', severity: 'critical', title: 'A server-side key is published in the site code', detail: 'This key is meant to stay on a server. Anyone who opens the site can copy it and use it with full rights, for example to read or delete every row of the database.', fix: 'Revoke the key now and create a new one. Then move every call that needs it to a server function, so the browser never sees it.' },
  'public-supabase-key': { check: 'service-keys', severity: 'info', title: 'A public Supabase key is in the site code', detail: 'This is normal: the anon/publishable key is meant for browsers. What protects your data is Row Level Security on every table.', fix: 'In Supabase, check that Row Level Security is on for every table and that each policy only allows what visitors should see.' },
  'public-firebase-key': { check: 'service-keys', severity: 'info', title: 'A Firebase or Google key is in the site code', detail: 'Keys of this kind are public by design. What matters are the Firebase security rules and the key restrictions.', fix: 'Check the Firestore/Storage rules, and restrict the key to your domains in the Google Cloud console.' },
  'secret-in-code': { check: 'secrets', severity: 'high', title: 'A secret appears in code sent to visitors', detail: 'Everything a page loads can be read by anyone. A key here is public.', fix: 'Revoke the secret and move the code that uses it to a server.' },
  'vulnerable-library': { check: 'libraries', severity: 'medium', title: 'A JavaScript library with known vulnerabilities', detail: '', fix: '' },

  'spf-missing': { check: 'spf', severity: 'medium', fixKey: 'spf', title: 'No SPF record', detail: 'Mail servers cannot check which servers may send email for your domain, so forged emails "from" you are easier to deliver.', fix: '' },
  'spf-multiple': { check: 'spf', severity: 'medium', fixKey: 'spf', title: 'More than one SPF record', detail: 'Two SPF records make SPF invalid, so receivers ignore it.', fix: 'Merge them into a single TXT record starting with v=spf1.' },
  'spf-open': { check: 'spf', severity: 'high', fixKey: 'spf', title: 'SPF allows any server to send as you (+all)', detail: '+all tells receivers that every server in the world is allowed to send your email.', fix: 'Replace +all with ~all or -all.' },
  'spf-soft': { check: 'spf', severity: 'low', fixKey: 'spf', title: 'SPF does not end with a clear rule', detail: 'Without ~all or -all at the end, receivers get no instruction for mail from other servers.', fix: 'End the record with ~all (or -all once you are sure the list is complete).' },
  'dmarc-missing': { check: 'dmarc', severity: 'medium', fixKey: 'dmarc', title: 'No DMARC policy', detail: 'Receivers have no instruction for emails that fail SPF and DKIM, so spoofed emails using your domain are more likely to reach inboxes.', fix: '' },
  'dmarc-none': { check: 'dmarc', severity: 'low', fixKey: 'dmarc', title: 'DMARC only monitors (p=none)', detail: 'Reports are collected, but forged emails are still delivered.', fix: 'After checking the reports for a few weeks, move to p=quarantine, then p=reject.' },
  'dnssec-off': { check: 'dnssec', severity: 'info', title: 'DNSSEC is not enabled', detail: 'DNS answers for the domain are not signed. Many large sites do without it; it mainly protects against DNS spoofing.', fix: 'Turn on DNSSEC at your DNS provider if it offers it with one click.' },
  'caa-missing': { check: 'caa', severity: 'info', fixKey: 'caa', title: 'No CAA record', detail: 'Any certificate authority may issue certificates for the domain.', fix: '' },
  'exposed-git': { check: 'exposed-files', severity: 'critical', title: "The site's Git repository can be downloaded", detail: 'Anyone can rebuild the source code and its whole history, which often includes passwords and keys that were committed once and later deleted.', fix: 'Block access to /.git on the server or remove the folder from the public directory, then change every secret that was ever committed.' },
  'exposed-env': { check: 'exposed-files', severity: 'critical', title: 'An environment file with settings and secrets can be downloaded', detail: 'Files like .env hold database passwords and API keys. Anyone can download this one.', fix: 'Remove the file from the public folder (or block .env files on the server) and change every value it contains, starting with the ones below.' },
  'exposed-config-backup': { check: 'exposed-files', severity: 'critical', title: 'A configuration backup with the database password can be downloaded', detail: 'Copies like wp-config.php.bak are served as plain text, so the database password inside is public.', fix: 'Delete the backup copies from the server and change the database password.' },
  'exposed-db-dump': { check: 'exposed-files', severity: 'critical', title: 'A database dump can be downloaded', detail: 'The file contains the database itself: user accounts, emails, orders, password hashes.', fix: 'Delete it from the public folder now, check the server logs to see whether it was downloaded, and treat the data as leaked.' },
  'exposed-backup-archive': { check: 'exposed-files', severity: 'high', title: 'A backup archive of the site can be downloaded', detail: 'Site backups usually contain the code, the configuration with its passwords, and often the database.', fix: 'Move backups out of the public folder and change the passwords they contain.' },
  'exposed-private-key': { check: 'exposed-files', severity: 'critical', title: 'A private key can be downloaded', detail: 'Whoever downloads it can impersonate your server or log in where the key is accepted.', fix: 'Delete it from the public folder, revoke it, and create a new one.' },
  'exposed-htpasswd': { check: 'exposed-files', severity: 'high', title: 'The password file of a protected area can be downloaded', detail: 'The .htpasswd file holds user names and password hashes, which can be cracked offline.', fix: 'Move the file outside the public folder and change those passwords.' },
  'exposed-debug': { check: 'exposed-files', severity: 'medium', title: 'Debug pages or logs are public', detail: 'Server status pages, phpinfo and error logs show paths, software versions, and sometimes visitor data or secrets.', fix: 'Delete these files or restrict them to your own address.' },
  'exposed-ds-store': { check: 'exposed-files', severity: 'low', title: 'A .DS_Store file lists the contents of a folder', detail: 'macOS leaves these files behind; they reveal file names that may not be linked anywhere.', fix: 'Delete .DS_Store files from the server and block them.' },
  'user-enumeration': { check: 'exposed-files', severity: 'low', title: 'WordPress lists the user names of the site', detail: 'The login names are the first half of what an attacker needs to guess passwords.', fix: 'Hide the users endpoint from visitors (most security plugins have a switch for it) and use strong passwords with two-factor login.' },
  'open-supabase-table': { check: 'open-database', severity: 'critical', title: 'Database tables can be read by anyone', detail: 'With the public key that ships in the site code, anyone can read these tables directly, without using the site. That is fine only for data meant to be public, like a product list.', fix: 'In Supabase, turn on Row Level Security for these tables and add policies that let each user read only their own rows.' },
  'open-firebase-rtdb': { check: 'open-database', severity: 'high', title: 'The Firebase Realtime Database can be read by anyone', detail: 'Its security rules allow reading without signing in.', fix: 'Change the database rules so reads require the right user (auth != null is only a first step).' },
  // Malware and phishing
  'site-listed': { check: 'blocklists', severity: 'critical', title: 'This site is on public phishing or malware lists', detail: 'Wallets and browsers that use these lists warn visitors or block the site. Either the site is used for phishing, or it was hacked, or it was listed by mistake.', fix: 'If the site is yours and clean, ask each list to remove it (MetaMask and Polkadot take requests on GitHub, ScamSniffer and OpenPhish by email). If it was hacked, clean it first.' },
  'listed-resource': { check: 'blocklists', severity: 'critical', title: 'The pages load code from a domain on phishing or malware lists', detail: 'A script or frame comes from a domain that the public lists flag as malicious. Whatever it serves runs on your pages with full access.', fix: 'Remove the script or frame. If you did not add it, the site was hacked: look for changed theme files, unknown plugins and new admin users.' },
  'listed-link': { check: 'blocklists', severity: 'medium', title: 'Pages link to sites on phishing or malware lists', detail: 'Visitors who follow these links land on known scam or malware pages. Hacked sites often get such links added.', fix: 'Remove the links. If you did not add them, check how they got there.' },
  'bad-cdn': { check: 'injected', severity: 'critical', title: 'A script comes from the polyfill.io network', detail: 'polyfill.io and the CDNs run by the same operator (bootcdn, bootcss, staticfile) served code that redirected visitors to scam sites in 2024. They can change what they serve at any time.', fix: 'Remove these scripts. If you need polyfills, use cdnjs.cloudflare.com/polyfill or host them yourself.' },
  'lookalike-domain': { check: 'lookalike', severity: 'medium', title: 'The address looks like a well-known brand', detail: '', fix: 'If this is your own business, nothing to do. If you are a visitor, check the address carefully before signing in or connecting a wallet.' },
  'malware-etherhiding': { check: 'injected', severity: 'critical', title: 'The page runs code it downloads from a blockchain contract', detail: '', fix: '' },
  'malware-clickfix': { check: 'injected', severity: 'critical', title: 'A fake verification copies a system command to visitors’ clipboards', detail: '', fix: '' },
  'malware-address-swapper': { check: 'injected', severity: 'critical', title: 'Address-swapping malware', detail: '', fix: '' },
  'malware-skimmer': { check: 'injected', severity: 'high', title: 'A script reads card fields and sends data out', detail: '', fix: '' },
  'malware-miner': { check: 'injected', severity: 'high', title: 'A cryptocurrency miner runs in visitors’ browsers', detail: '', fix: '' },
  'malware-shai-hulud': { check: 'injected', severity: 'critical', title: 'Shai-Hulud worm', detail: '', fix: '' },
  'hidden-iframe': { check: 'injected', severity: 'medium', title: 'An invisible frame loads another site', detail: 'Frames that are 0 or 1 pixel wide, or hidden with CSS, are a common sign of code injected into hacked sites: the visitor never sees what the frame loads.', fix: 'If you did not add this frame (for a known service), remove it and look for how it was added.' },
  'spam-links': { check: 'injected', severity: 'high', title: 'Hidden links to other sites (SEO spam)', detail: 'Blocks hidden with CSS hold links to other sites. Attackers add these to hacked sites to push spam sites up in search results; search engines then penalise your site.', fix: 'Remove them, then find how they got in: outdated plugins or themes, or a stolen admin password.' },
  'code-after-html': { check: 'injected', severity: 'medium', title: 'Code appears after the end of the page', detail: 'Something adds a script after the closing </html> tag. Normal templates do not, but injected code often does.', fix: 'Check the theme files, the server configuration and any plugin that adds code to every page.' },
  'obfuscated-inline': { check: 'injected', severity: 'medium', title: 'Obfuscated code inside the page', detail: 'An inline script is packed or decoded before it runs. Legitimate code rarely does this inside the page; injected code often does.', fix: 'Find where this script comes from. If you cannot explain it, treat the site as hacked.' },
  'obfuscated-loader': { check: 'injected', severity: 'high', title: 'Obfuscated code that loads more code or sends visitors elsewhere', detail: 'An inline script is decoded at run time and then adds a script or changes the page address. This is how injected malware loaders usually look.', fix: 'Remove it, then look for unknown plugins, changed theme files and admin users you did not create, and change every password.' },
  'external-refresh': { check: 'redirects', severity: 'high', title: 'The page sends visitors to another site', detail: 'A meta refresh tag moves every visitor to a different domain.', fix: 'Remove the tag if you did not add it on purpose.' },
  'conditional-redirect': { check: 'redirects', severity: 'high', title: 'Some visitors are redirected to another site', detail: 'A script sends visitors elsewhere depending on where they come from or which device they use. Hacked sites do this so the owner, who visits directly, never notices.', fix: 'Remove the script and check how it was added.' },
  'hidden-redirect': { check: 'redirects', severity: 'critical', title: 'Visitors from phones or from Google are sent to another site', detail: 'Opened like a phone user arriving from a Google search, the site ends up on a different domain. Opened directly, it does not. This is the classic sign of a hacked site.', fix: 'Look in .htaccess or the server configuration, the theme files and recently changed plugins for redirect rules. Then change all passwords.' },
  'cloaked-scripts': { check: 'redirects', severity: 'high', title: 'Phone visitors from Google get extra scripts', detail: 'The page served to a phone arriving from a search engine loads scripts from domains that the normal page does not. Hacked sites hide their injected code this way.', fix: 'Find where these scripts are added (server rules, plugins, theme files) and remove them.' },

  // Wallet safety
  'malware-drainer': { check: 'drainer', severity: 'critical', title: 'Code that behaves like a wallet drainer', detail: '', fix: '' },
  'wallet-suspicious': { check: 'drainer', severity: 'medium', title: 'Wallet code with an unusual pattern', detail: '', fix: '' },
  'telegram-exfil': { check: 'drainer', severity: 'high', title: 'The code sends data to a Telegram bot', detail: '', fix: '' },
  'discord-webhook': { check: 'drainer', severity: 'high', title: 'A Discord webhook address is in the code', detail: '', fix: '' },
  'seed-phrase-form': { check: 'drainer', severity: 'critical', title: 'The site asks for a wallet recovery phrase or private key', detail: 'No wallet, exchange or dapp ever needs your recovery phrase on a website. Pages that ask for it exist to empty wallets.', fix: 'If this is not your page, the site was hacked or is a phishing site. If you are a visitor, never type a recovery phrase into a website.' },
  'malicious-library': { check: 'wallet', severity: 'critical', title: 'A library version published by attackers', detail: '', fix: '' },
  'wallet-cdn-unpinned': { check: 'wallet', severity: 'high', title: 'Wallet code is loaded from a public CDN without a fixed version or integrity check', detail: 'Whatever the CDN serves runs with access to your visitors’ wallets. If the package is hijacked, the new code reaches your site at once: this is how the Ledger Connect Kit drainer spread in December 2023.', fix: 'Install the wallet library with your package manager and bundle it, or pin an exact version and add an integrity="sha384-…" attribute.' },
  'wallet-runtime-cdn': { check: 'wallet', severity: 'high', title: 'Wallet code downloads more code from a CDN at run time', detail: 'The code fetches a wallet library from a CDN when the page runs, without a fixed version. You do not control what it gets.', fix: 'Replace the loader with the library itself, installed and bundled at a fixed version.' },
  'dapp-no-csp': { check: 'wallet', severity: 'high', title: 'A page that connects wallets has no Content-Security-Policy for scripts', detail: 'Pages that ask wallets for signatures are the main target of injected drainers. A script-src policy stops scripts from unexpected domains, which is how most front-end attacks run.', fix: "Add a Content-Security-Policy with script-src 'self' plus the exact domains you load scripts from, and a connect-src listing your RPC and API endpoints." },
  'walletconnect-domains': { check: 'wallet', severity: 'info', title: 'Restrict your WalletConnect project to your domains', detail: 'The project ID in your code is public by design. Restricting it to your domains in the Reown dashboard stops other sites from showing your project name and logo in wallets.', fix: 'In the Reown (WalletConnect) dashboard, open the project and list your domains under the allowed origins.' },
  'cdn-floating': { check: 'sri', severity: 'medium', title: 'Scripts from public CDNs are loaded at whatever version is newest', detail: 'Addresses like @latest, @1 or no version at all let the CDN serve any new release. When a package is hijacked, sites loading it this way run the malicious version within minutes (Lottie Player, October 2024).', fix: 'Use an exact version in the address and add an integrity attribute, or bundle the library with your code.' },

  // Domain registration
  'domain-unlocked': { check: 'registrar', severity: 'info', title: 'The domain has no transfer lock', detail: 'A transfer lock at the registrar stops the domain from being moved to another registrar without your confirmation. Hijacked domains are a common way to take over crypto front-ends.', fix: 'Turn on the transfer lock (often called Registrar Lock or Domain Lock) at your registrar, and use two-factor login there.' },
  'domain-expiring': { check: 'registrar', severity: 'medium', title: 'The domain expires soon', detail: 'When a domain expires, anyone can register it and take over the site and its email.', fix: 'Renew it and turn on automatic renewal.' },
  'domain-new-wallet': { check: 'registrar', severity: 'high', title: 'A very new domain asks visitors to connect a wallet', detail: 'Phishing and drainer sites live on domains registered days or weeks earlier. A new dapp is possible, but visitors should be careful.', fix: 'If this is your new project, nothing to fix. If you are a visitor, check the address against the project’s official links first.' },

  // Uploads
  'upload-forms': { check: 'uploads', severity: 'info', title: 'Forms accept file uploads', detail: 'Upload forms are a common way into a server. What matters is what the server does with the file: the type it allows, where it stores it and whether it can run it.', fix: 'Check that the server accepts only the types you need, renames uploaded files, stores them outside the public folder (or where scripts cannot run), and serves them as downloads.' },
  'upload-directory-listing': { check: 'uploads', severity: 'medium', title: 'The uploads folder lists its files', detail: 'Anyone can browse every uploaded file, including ones never linked anywhere, such as CVs, invoices or exports.', fix: 'Turn off directory listing (Options -Indexes on Apache, autoindex off on nginx), or add an empty index file.' },
  'upload-executes': { check: 'uploads', severity: 'critical', title: 'An uploaded file runs as code on the server', detail: 'The test file vaglio uploaded was executed by the server. Anyone who can use this form can take over the site.', fix: 'Block the upload of script files, store uploads outside the public folder, and disable script execution in the upload folder (php_flag engine off, or a deny rule for .php there).' },
  'upload-active-content': { check: 'uploads', severity: 'high', title: 'Uploaded HTML or SVG files are served from your domain', detail: 'A file with scripts uploaded through the form opens as a page on your own domain, so it can steal sessions or show a fake login in your name.', fix: 'Refuse HTML and SVG uploads, or serve uploads from a separate domain with Content-Disposition: attachment.' },
  'upload-source-public': { check: 'uploads', severity: 'medium', title: 'Uploaded script files are stored in a public folder', detail: 'The test PHP file was stored and can be downloaded, though the server did not run it. A configuration change could make it run.', fix: 'Refuse script file types and store uploads outside the public folder.' },
  'upload-accepted': { check: 'uploads', severity: 'low', title: 'The form accepted file types it probably does not need', detail: 'The server did not refuse script, HTML or SVG test files. vaglio could not find where they were stored, so it could not check whether they can run.', fix: 'Allow only the file types the form needs, checked on the server, not only in the browser.' },
  'dangling-cname': { check: 'subdomains', severity: 'medium', title: 'A subdomain points to a name that no longer exists', detail: 'If someone registers the name it points to, they can serve their own content on your subdomain (subdomain takeover).', fix: 'Delete these DNS records, or point them somewhere you control.' },
};

// What the sieve shows, in order: one hole per check.
const CHECKS = [
  ['https', 'HTTPS'], ['redirect', 'Redirect to HTTPS'], ['cert', 'Trusted certificate'], ['cert-expiry', 'Certificate not expiring'],
  ['tls13', 'TLS 1.3'], ['legacy-tls', 'No TLS 1.0 or 1.1'], ['pq', 'Post-quantum key exchange'],
  ['hsts', 'HSTS'], ['csp', 'Content-Security-Policy'], ['framing', 'Clickjacking protection'], ['nosniff', 'No MIME sniffing'],
  ['referrer', 'Referrer-Policy'], ['permissions', 'Permissions-Policy'], ['banner', 'No version leaks'],
  ['cookies', 'Secure cookies'], ['cookies-httponly', 'Session cookies protected'],
  ['mixed', 'No mixed content'], ['forms', 'Forms over HTTPS'], ['sri', 'CDN scripts pinned'],
  ['service-keys', 'No server keys in code'], ['secrets', 'No secrets in code'], ['libraries', 'No vulnerable libraries'],
  ['spf', 'SPF'], ['dmarc', 'DMARC'], ['dnssec', 'DNSSEC'], ['caa', 'CAA'], ['subdomains', 'No dangling subdomains'],
  ['exposed-files', 'No files that should be private'], ['open-database', 'Database not readable by anyone'],
  ['blocklists', 'Not on phishing or malware lists'], ['lookalike', 'Not a look-alike address'], ['injected', 'No injected or malicious code'],
  ['redirects', 'No hidden redirects'], ['drainer', 'No wallet drainer'], ['wallet', 'Wallet code loaded safely'],
  ['registrar', 'Domain locked and renewed'], ['uploads', 'File uploads safe'],
];

// ---------- headers ----------
function parseCsp(value) {
  const d = {};
  for (const part of (value || '').split(';')) {
    const [name, ...rest] = part.trim().split(/\s+/);
    if (name && d[name.toLowerCase()] === undefined) d[name.toLowerCase()] = rest;
  }
  return d;
}

function headerIssues(h, isHttps) {
  const issues = [];
  const table = {};
  if (isHttps) {
    const hsts = h['strict-transport-security'];
    const age = hsts ? Number((/max-age\s*=\s*"?(\d+)/i.exec(hsts) || [])[1]) : NaN;
    table.hsts = hsts ? (age >= 15552000 ? 'ok' : 'weak') : 'missing';
    if (!hsts) issues.push({ id: 'hsts-missing' });
    else if (!(age >= 15552000)) issues.push({ id: 'hsts-short', evidence: hsts });
  }
  const csp = h['content-security-policy'];
  const cspRo = h['content-security-policy-report-only'];
  if (!csp && !cspRo) {
    table.csp = 'missing';
    issues.push({ id: 'csp-missing' });
  } else if (!csp) {
    table.csp = 'weak';
    issues.push({ id: 'csp-report-only', evidence: cspRo });
  } else {
    const d = parseCsp(csp);
    const src = d['script-src'] || d['script-src-elem'] || d['default-src'];
    if (!src) {
      table.csp = 'weak';
      issues.push({ id: 'csp-no-scripts', evidence: csp });
    } else {
      const strict = src.some((s) => /^'(nonce-|sha(256|384|512)-|strict-dynamic')/i.test(s));
      const loose = src.some((s) => s === "'unsafe-inline'" || s === '*' || /^https?:$/i.test(s));
      table.csp = loose && !strict ? 'weak' : 'ok';
      if (loose && !strict) issues.push({ id: 'csp-weak-scripts', evidence: csp });
    }
  }
  const xfo = (h['x-frame-options'] || '').trim().toLowerCase();
  const fa = csp && parseCsp(csp)['frame-ancestors'];
  table.framing = xfo === 'deny' || xfo === 'sameorigin' || fa ? 'ok' : 'missing';
  if (table.framing !== 'ok') issues.push({ id: 'clickjacking' });
  table.nosniff = /nosniff/i.test(h['x-content-type-options'] || '') ? 'ok' : 'missing';
  if (table.nosniff !== 'ok') issues.push({ id: 'nosniff-missing' });
  table.referrer = h['referrer-policy'] ? 'ok' : 'missing';
  if (!h['referrer-policy']) issues.push({ id: 'referrer-missing' });
  table.permissions = h['permissions-policy'] ? 'ok' : 'missing';
  if (!h['permissions-policy']) issues.push({ id: 'permissions-missing' });
  const server = h.server || '';
  const powered = h['x-powered-by'] || '';
  if (/\d+\.\d+/.test(server) || /\d+\.\d+/.test(powered)) {
    table.banner = 'weak';
    issues.push({ id: 'server-version', evidence: [server && `Server: ${server}`, powered && `X-Powered-By: ${powered}`].filter(Boolean).join('  ') });
  } else {
    table.banner = 'ok';
    if (powered) issues.push({ id: 'powered-by', evidence: `X-Powered-By: ${powered}` });
  }
  return { issues, table };
}

const HEADER_ROWS = [
  ['hsts', 'Strict-Transport-Security', 'strict-transport-security'],
  ['csp', 'Content-Security-Policy', 'content-security-policy'],
  ['framing', 'X-Frame-Options / frame-ancestors', 'x-frame-options'],
  ['nosniff', 'X-Content-Type-Options', 'x-content-type-options'],
  ['referrer', 'Referrer-Policy', 'referrer-policy'],
  ['permissions', 'Permissions-Policy', 'permissions-policy'],
  ['banner', 'Server / X-Powered-By', 'server'],
];

// ---------- cookies ----------
const SESSION_NAME = /sess|sid\b|^sid|auth|token|login|jwt|connect\.sid|phpsessid|wordpress_logged_in|wordpress_sec|laravel_session|_session|remember|csrf/i;

function cookieIssues(setCookie, isHttps) {
  const out = [];
  for (const line of setCookie) {
    const [pair, ...attrs] = line.split(';');
    const name = pair.split('=')[0].trim();
    if (!name) continue;
    const a = attrs.map((x) => x.trim().toLowerCase());
    // A cookie being deleted is not a risk.
    if (a.some((x) => /^max-age=0$/.test(x) || /^expires=.*19[67]\d/.test(x))) continue;
    const secure = a.includes('secure');
    const httpOnly = a.includes('httponly');
    const sameSite = a.some((x) => x.startsWith('samesite='));
    const session = SESSION_NAME.test(name);
    if (isHttps && !secure) out.push({ id: 'cookie-no-secure', name, severity: session ? 'medium' : 'low' });
    if (session && !httpOnly && !/csrf|xsrf/i.test(name)) out.push({ id: 'cookie-no-httponly', name });
    if (session && !sameSite) out.push({ id: 'cookie-no-samesite', name });
  }
  return out;
}

// ---------- page content ----------
const PUBLIC_CDNS = /(^|\.)(cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|ajax\.googleapis\.com|ajax\.aspnetcdn\.com|cdn\.rawgit\.com|rawcdn\.githack\.com|cdn\.skypack\.dev|esm\.sh)$/i;

function contentIssues(page, info) {
  const out = [];
  const https = page.url.startsWith('https:');
  if (https) {
    for (const s of info.scripts) if (s.url && s.url.startsWith('http:')) out.push({ id: 'mixed-active', evidence: s.url });
    for (const s of info.stylesheets) if (s.url.startsWith('http:')) out.push({ id: 'mixed-active', evidence: s.url });
    for (const f of info.frames) if (f.url.startsWith('http:')) out.push({ id: 'mixed-active', evidence: f.url });
    for (const m of info.media) if (m.url.startsWith('http:')) out.push({ id: 'mixed-passive', evidence: m.url });
  }
  for (const f of info.forms) {
    if (f.action && f.action.startsWith('http:') && (https || f.password || f.method === 'post')) out.push({ id: 'form-insecure', evidence: f.action });
    if (!https && f.password) out.push({ id: 'password-over-http', evidence: page.url });
  }
  for (const s of info.scripts) {
    if (!s.url || s.integrity) continue;
    let host;
    try {
      host = new URL(s.url).hostname;
    } catch {
      continue;
    }
    if (PUBLIC_CDNS.test(host)) out.push({ id: 'sri-missing', evidence: s.url });
  }
  if (info.generator && /\d+\.\d+/.test(info.generator)) out.push({ id: 'cms-version', evidence: info.generator });
  return out;
}

// ---------- platform ----------
function detectHosting(h) {
  const server = (h.server || '').toLowerCase();
  const via = (h.via || '').toLowerCase();
  if (server.includes('cloudflare') || h['cf-ray']) return 'Cloudflare';
  if (h['x-vercel-id'] || server.includes('vercel')) return 'Vercel';
  if (h['x-nf-request-id'] || server.includes('netlify')) return 'Netlify';
  if (server === 'hcdn' || h['x-hcdn-request-id'] || h['x-hcdn-cache-status']) return 'Hostinger';
  if (server.includes('github.com')) return 'GitHub Pages';
  if (h['x-amz-cf-id'] || via.includes('cloudfront')) return 'Amazon CloudFront';
  if (h['x-render-origin-server']) return 'Render';
  if (h['fly-request-id'] || server.includes('fly/')) return 'Fly.io';
  if (server.includes('railway') || h['x-railway-request-id'] || h['x-railway-edge']) return 'Railway';
  if (server.includes('google frontend')) return 'Google Cloud';
  if (h['x-shopify-stage'] || h['x-shopid']) return 'Shopify';
  if (h['x-wix-request-id'] || server.includes('pepyaka')) return 'Wix';
  if (server.includes('squarespace')) return 'Squarespace';
  if (server.includes('litespeed')) return 'LiteSpeed';
  if (server.includes('nginx')) return 'nginx';
  if (server.includes('apache')) return 'Apache';
  if (server.includes('microsoft-iis')) return 'IIS';
  if (/express/i.test(h['x-powered-by'] || '')) return 'Express';
  return null;
}

function detectApps(html, h, scriptUrls) {
  const apps = new Set();
  const s = scriptUrls.join(' ');
  if (/\/wp-content\/|\/wp-includes\//.test(html + s)) apps.add('WordPress');
  if (/__NEXT_DATA__|\/_next\/static\//.test(html + s)) apps.add('Next.js');
  if (/\/_nuxt\//.test(html + s)) apps.add('Nuxt');
  if (/\/_astro\/|data-astro-cid/.test(html + s)) apps.add('Astro');
  if (/cdn\.shopify\.com/.test(html + s)) apps.add('Shopify');
  if (/static\.wixstatic\.com|wix-bolt/.test(html)) apps.add('Wix');
  if (/data-wf-page|webflow\.js/i.test(html + s)) apps.add('Webflow');
  if (/static1\.squarespace\.com/.test(html)) apps.add('Squarespace');
  if (/content="Ghost \d/i.test(html)) apps.add('Ghost');
  if (/\.supabase\.co\b/.test(html + s)) apps.add('Supabase');
  if (/firebaseapp\.com|firebaseio\.com|firebasestorage/.test(html + s)) apps.add('Firebase');
  if (/lovable\.(app|dev)|gptengineer/.test(html + s)) apps.add('Lovable');
  if (/\/assets\/index-[\w-]{6,}\.js/.test(s)) apps.add('Vite');
  if (/PHP\//i.test(h['x-powered-by'] || '')) apps.add('PHP');
  return [...apps];
}

// ---------- keys in served code ----------
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const SB_SECRET = /\bsb_secret_[A-Za-z0-9_-]{16,}/g;
const SB_PUBLIC = /\bsb_publishable_[A-Za-z0-9_-]{16,}/g;

function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(part, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

// Returns [{ id, offset, length, label }] for the platform rules, in vaglio's rule format.
function platformRule(file, add) {
  const mask = (s) => `${s.slice(0, 10)}…[redacted, ${s.length} chars]`;
  let m;
  JWT.lastIndex = 0;
  while ((m = JWT.exec(file.text))) {
    const p = decodeJwtPayload(m[0]);
    if (!p || typeof p !== 'object') continue;
    const role = String(p.role || '');
    const supabase = /supabase/i.test(String(p.iss || '')) || /^(anon|service_role)$/.test(role);
    if (role === 'service_role') {
      add({ id: 'exposed-service-key', category: 'platform', severity: 'critical', title: 'Supabase service_role key', offset: m.index, length: m[0].length, mask, secret: m[0] });
    } else if (supabase && role === 'anon') {
      add({ id: 'public-supabase-key', category: 'platform', severity: 'info', title: 'Supabase anon key', offset: m.index, length: m[0].length, mask, secret: m[0] });
    }
  }
  SB_SECRET.lastIndex = 0;
  while ((m = SB_SECRET.exec(file.text))) add({ id: 'exposed-service-key', category: 'platform', severity: 'critical', title: 'Supabase secret key', offset: m.index, length: m[0].length, mask, secret: m[0] });
  SB_PUBLIC.lastIndex = 0;
  while ((m = SB_PUBLIC.exec(file.text))) add({ id: 'public-supabase-key', category: 'platform', severity: 'info', title: 'Supabase publishable key', offset: m.index, length: m[0].length, mask, secret: m[0] });
}

// vaglio's general secret rules, mapped to what they mean on a public website.
const SECRET_MAP = {
  'aws-access-key': 'critical', 'github-token': 'critical', 'stripe-live-key': 'critical', 'slack-token': 'critical',
  'pem-private-key': 'critical', 'seed-phrase': 'critical', 'hex-private-key': 'high', 'hardcoded-credential': 'medium', 'credential-in-url': 'medium',
};

// ---------- libraries ----------
const LIB_NAMES = ['jquery-ui', 'jquery-migrate', 'jquery', 'bootstrap', 'lodash', 'underscore', 'moment', 'angular', 'vue', 'handlebars', 'axios', 'dompurify'];
const VER = '(\\d+\\.\\d+\\.\\d+)';

function libsFromUrl(url) {
  const out = [];
  let u;
  try {
    u = new URL(url);
  } catch {
    return out;
  }
  const p = decodeURIComponent(u.pathname).toLowerCase();
  let m;
  if ((m = new RegExp(`/npm/(@?[\\w.-]+(?:/[\\w.-]+)?)@${VER}`).exec(p)) || (/unpkg\.com$/.test(u.hostname) && (m = new RegExp(`^/(@?[\\w.-]+(?:/[\\w.-]+)?)@${VER}`).exec(p)))) {
    out.push({ name: m[1], version: m[2], how: 'address' });
  } else if ((m = new RegExp(`/ajax/libs/([\\w.-]+)/${VER}/`).exec(p))) {
    // cdnjs names that differ from the npm package name the vulnerability database uses.
    const map = {
      jqueryui: 'jquery-ui', 'twitter-bootstrap': 'bootstrap', 'moment.js': 'moment', 'angular.js': 'angular', prism: 'prismjs',
      'lodash.js': 'lodash', 'underscore.js': 'underscore', 'handlebars.js': 'handlebars', 'Chart.js': 'chart.js', 'chart.js': 'chart.js',
      'popper.js': 'popper.js', 'select2': 'select2', 'jquery-validate': 'jquery-validation', 'jquery.form': 'jquery-form', 'fancybox': '@fancyapps/fancybox',
    };
    out.push({ name: map[m[1]] || m[1], version: m[2], how: 'address' });
  } else {
    const file = p.split('/').pop();
    for (const name of LIB_NAMES) {
      const re = new RegExp(`^${name.replace(/[.-]/g, '[.-]?')}[.-]v?${VER}(?:[.-]min)?\\.js$`);
      if ((m = re.exec(file))) {
        out.push({ name, version: m[1], how: 'address' });
        break;
      }
    }
    // WordPress serves its bundled copies with ?ver=<version>
    const ver = (u.searchParams.get('ver') || '').match(/^\d+\.\d+\.\d+/);
    if (!out.length && ver && /\/wp-includes\/js\//.test(p)) {
      if (/\/jquery\/jquery(\.min)?\.js$/.test(p)) out.push({ name: 'jquery', version: ver[0], how: 'address', bundledBy: 'WordPress' });
      else if (/\/jquery\/jquery-migrate(\.min)?\.js$/.test(p)) out.push({ name: 'jquery-migrate', version: ver[0], how: 'address', bundledBy: 'WordPress' });
      else if (/\/jquery\/ui\/[\w-]+(\.min)?\.js$/.test(p)) out.push({ name: 'jquery-ui', version: ver[0], how: 'address', bundledBy: 'WordPress' });
    }
  }
  return out.filter((x) => x.name && x.version);
}

const BANNERS = [
  ['jquery', new RegExp(`jQuery (?:JavaScript Library )?v${VER}`)],
  ['jquery-ui', new RegExp(`jQuery UI - v${VER}`)],
  ['jquery-migrate', new RegExp(`jQuery Migrate - v${VER}`)],
  ['bootstrap', new RegExp(`Bootstrap v${VER} \\(https?://getbootstrap`)],
  ['angular', new RegExp(`@license AngularJS v${VER}`)],
  ['vue', new RegExp(`Vue\\.js v${VER}`)],
  ['handlebars', new RegExp(`@license handlebars v${VER}`, 'i')],
  ['dompurify', new RegExp(`@license DOMPurify ${VER}`)],
  ['axios', new RegExp(`Axios v${VER}`)],
  ['moment', new RegExp(`//! moment\\.js[\\s\\S]{0,40}//! version : ${VER}`)],
];

function libsFromCode(text) {
  const out = [];
  for (const [name, re] of BANNERS) {
    const m = re.exec(text);
    if (m) out.push({ name, version: m[1], how: 'banner' });
  }
  if (/lodash\.com/.test(text)) {
    const m = /\bVERSION\s*=\s*["'](4\.\d+\.\d+)["']/.exec(text);
    if (m) out.push({ name: 'lodash', version: m[1], how: 'banner' });
  }
  return out;
}

function compareVersions(a, b) {
  const pa = String(a).split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

module.exports = {
  ISSUES, CHECKS, HEADER_ROWS, headerIssues, cookieIssues, contentIssues, detectHosting, detectApps,
  platformRule, SECRET_MAP, libsFromUrl, libsFromCode, compareVersions, parseCsp, decodeJwtPayload,
};
