# NOVA — Open-Source Antivirus & Phishing Scanner

**NOVA is an experimental open-source security scanner for suspicious URLs, files, phishing messages, and screenshots.** It combines a React frontend with a Node.js analysis backend, YARA-X static rules, OCR, and optional threat-intelligence lookups.

Use NOVA to investigate suspicious links, inspect files without executing them, and review potentially fraudulent messages. The scanner reports evidence and uncertainty; it does not guarantee that an item is safe or replace endpoint protection.

**Try it:** [Live NOVA scanner](https://mouadhhhallem.github.io/nova/) · [Hosted application](https://nova-scanner.onrender.com) · [Report a bug](https://github.com/mouadhhhallem/nova/issues/new?template=bug_report.md) · [Contribute](COMMUNITY.md)

**Built with:** React · TypeScript · Node.js · YARA-X · Tesseract.js


**Live:** [GitHub Pages](https://mouadhhhallem.github.io/nova/) · [full app on Render](https://nova-scanner.onrender.com) — both run the real engine; the Pages build calls the Render API.

![NOVA link scanner](docs/screenshots/link-scanner.png?v=3)

| File scanner | Message scanner |
| --- | --- |
| ![NOVA file scanner](docs/screenshots/file-scanner.png?v=3) | ![NOVA message scanner](docs/screenshots/message-scanner.png?v=3) |

```
src/                     React frontend (unchanged design)
server/src/              scanner API (Node.js, no framework)
server/rules/nova.yar    YARA-X rules bundled with NOVA
server/test/             automated tests
server/test-support/     synthetic fixtures used by the tests
scripts/dev.mjs          runs the API and Vite together
```

## Run it

```bash
npm install
npm run dev:full      # API on 127.0.0.1:8787 + Vite on 127.0.0.1:5173
```

Open http://127.0.0.1:5173. Vite proxies `/api` to the scanner API.

Other scripts:

| Script | Purpose |
| --- | --- |
| `npm run dev` | Frontend only (requires the API to be running separately) |
| `npm run server` | Scanner API only |
| `npm run build` | Typecheck and build the frontend into `dist/` |
| `npm start` | Serve the built frontend **and** the API from port 8787 |
| `npm test` | Run the scanner test suite |

To run a production-style single process:

```bash
npm run build
npm start            # http://127.0.0.1:8787
```

## Hosting (public deployment)

### One-click Render deploy (full app)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/mouadhhhallem/nova)

[`render.yaml`](render.yaml) builds the frontend and starts the Node API, so the deployed URL serves the whole app from one origin — link, file and message scans all work there. The free instance sleeps when idle, so the first scan after a pause can take about 30 seconds to wake.

### GitHub Pages (static interface)

The frontend is also published to GitHub Pages from the `gh-pages` branch (**Settings → Pages → Deploy from a branch**). The interface uses hash routing (`/#/file-scanner`), so it works on a project page without a server rewrite rule. Publish an update with:

```bash
npm run build
# copy dist/ to the root of the gh-pages branch and push it
```

GitHub Pages serves static files only and **cannot run the Node scanner API**. To make the Pages build scan through a hosted API, build it with the API origin and republish:

```bash
VITE_API_BASE_URL=https://your-service.onrender.com npm run build
```

Without that variable the static page calls `/api` on its own origin and reports that the scanner engine is not hosted there. The API allows the Pages origin through `NOVA_CORS_ORIGINS`, which `render.yaml` already sets.

Start commands, ports and every environment variable are listed above.

## API

| Method | Path | Body | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | – | Engine capabilities, limits, configured intelligence sources |
| `POST` | `/api/scan/link` | JSON `{ "url": "..." }` | Link scan |
| `POST` | `/api/scan/file` | `multipart/form-data`, field `file` | File scan |
| `POST` | `/api/scan/message` | `multipart/form-data`, fields `message` and/or `screenshot` | Screenshot / message scan |

Errors use a stable shape and HTTP status:

```json
{ "error": { "code": "BLOCKED_TARGET", "message": "…", "details": null, "requestId": "…" } }
```

`INVALID_URL` 400, `UNSUPPORTED_SCHEME` 400, `UNSUPPORTED_FILE` 415, `FILE_TOO_LARGE` 413, `BLOCKED_TARGET` 422, `DNS_FAILURE` 422, `FETCH_FAILED` 502, `FETCH_TIMEOUT` 504, `SCANNER_BUSY` 503, `RATE_LIMITED` 429, `INTERNAL_ERROR` 500.

Every report has this shape:

```json
{
  "severity": "safe | suspicious | threat | unknown",
  "verdict": "…",
  "summary": "…",
  "findings": [{ "title": "…", "explanation": "…", "severity": "…" }],
  "timestamp": "ISO-8601",
  "source": "…",
  "mode": "live",
  "engine": {
    "name": "NOVA static analysis engine",
    "version": "1.0.0",
    "checks": [{ "name": "…", "status": "ok | failed | skipped | unavailable", "detail": "…" }],
    "intel": { "status": "…", "detail": "…", "results": [] },
    "hashes": { "sha256": "…" },
    "extractedText": "…",
    "executedContent": false
  }
}
```

## What the Link Scanner actually does

1. **Validation and normalisation** – requires http/https, rejects embedded credentials, non-public ports (80/443/8080/8443) and single-label hosts. Missing schemes are completed as `https://`.
2. **DNS investigation** – A, AAAA, MX, NS, TXT and CNAME records plus SPF and DMARC for the host.
3. **Safe retrieval** – resolves the host, rejects private/loopback/link-local/reserved/NAT64/6to4 addresses, pins the validated IP for the connection (DNS-rebinding resistant), follows redirects manually with re-validation at every hop, caps body size, time and redirect count. Non-text bodies are not downloaded.
4. **HTML inspection** – parses the DOM (never renders it): forms and their actions, password/OTP/hidden/file inputs, iframes (including hidden and `data:`/`srcdoc` frames), meta refresh, external resources, mixed content, inline event handlers, links and objects.
5. **Static JavaScript analysis** – inline scripts plus same-site external scripts (size-capped): `eval`, `Function`, `unescape`, `decodeURIComponent`, `String.fromCharCode`, `atob`, Base64 blobs, hex obfuscation, ActiveX, WScript/PowerShell, clipboard and key capture, wallet/seed-phrase prompts, hidden iframes, cookie exfiltration, client-side redirects.
6. **Redirect and TLS evidence** – full redirect chain, cross-domain hops, HTTPS downgrade, final IP literal, certificate subject/issuer/expiry.
7. **URL and domain intelligence** – shorteners, IP-literal hosts, punycode, abusive TLDs, deep sub-domains, free hosting, hyphenation, brand names in host/path, typosquats (edit distance) and brand impersonation combined with credential forms.
8. **Threat intelligence (optional)** – VirusTotal URL and domain reports, Google Safe Browsing lookup, including domain registration age when VirusTotal supplies it.

Scripts on the page are never executed.

## What the File Scanner actually does

1. Validates extension (allow-list), non-empty content and the 100 MiB cap.
2. Computes SHA-256, SHA-1 and MD5, plus whole-file entropy.
3. Detects the real container from magic bytes and flags extension mismatches.
4. Runs the bundled YARA-X rules in WebAssembly with a hard 5 s timeout.
5. Applies a type-specific static analyser:
   - **PE** – DOS/COFF/optional headers, machine, subsystem, compile timestamp, section table and entropy, writable+executable sections, packer section names, overlay size, import table (DLLs, functions, injection-related APIs), Authenticode presence.
   - **PDF** – `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`, encryption, object/stream counts and the script-on-open combination.
   - **ZIP / OOXML** – central-directory parsing without extraction, `[Content_Types].xml` macro flags, `vbaProject.bin`, embedded executables and scripts, encryption, path traversal, extreme compression ratios. Small metadata entries are inflated in memory under a 1 MB cap.
   - **APK / IPA** – checks package structure and selected manifest, bytecode, native-library, signing, bundle-metadata and provisioning-file names. NOVA does not decode Android permissions, decompile app code, verify app signatures or execute either platform's apps.
   - **OLE (DOC/XLS/PPT/MSI) and RTF** – macro storage markers, auto-run entry points (`AutoOpen`, `Document_Open`, `Workbook_Open`), shell/process references, download APIs, embedded objects.
   - **Images** – dimensions, trailing data after the logical end of file, embedded `MZ`/`PK`/`%PDF`/`<?php`/HTML signatures, metadata chunks.
   - **Scripts/HTML/text** – the same static primitives as the link scanner, plus PowerShell/`certutil`/BITS/`mshta`/`regsvr32`/WMIC patterns and embedded URLs.
6. Looks up the SHA-256 hash in the configured threat-intelligence providers.

Uploads are streamed to a per-upload temporary directory while receiving, then loaded for static analysis and removed after the scan. NOVA never executes uploaded content.

The file form accepts files up to 100 MiB. Users can separately opt in to submit a file of up to 32 MiB to MalwareAnalyzer by Cyble for public analysis. Submitted samples and reports may be publicly visible; never submit private or sensitive files. NOVA does not fetch provider reports automatically. Android dynamic analysis depends on the provider's available sandbox tier, and iOS apps are not dynamically executed by the provider. Files over 32 MiB are scanned locally only.

## What the Screenshot / Message Scanner actually does

1. Validates the text length (20 000 characters) and screenshot type/size (PNG, JPEG, GIF, WebP, BMP up to 10 MB, checked by magic bytes).
2. Extracts text from the screenshot with a local Tesseract worker (English model, downloaded on first use and reused for the process lifetime) and reports OCR confidence.
3. Analyses the combined text for urgency, account-suspension claims, credential/OTP requests, payment and gift-card demands, held-parcel and toll fees, new-number impersonation, tech-support scams, remote-access tools, attachments/macros, secrecy requests, claimed authority, legal threats, wallet seed-phrase requests, prize and investment fraud, defanged links and bulk-SMS wording. Initial Arabic wording checks cover account threats, credential requests, delivery fees, prize claims, new-number requests, job offers and refund callbacks. Leetspeak and spaced-out letters are normalised before matching.
4. Finds links (including `hxxp` and `[.]` defanged forms) and subjects them to URL/domain checks and optional reputation lookups. Links are not opened automatically.
5. Correlates combinations (urgency + credential request, urgency + payment, brand claim + mismatched link) and quotes the matched text as evidence.
Detection is fully deterministic and runs in the scanner itself: nothing is downloaded in the browser, no model weights are fetched and no AI API key is needed. Weak, ambiguous wording is weighted below the suspicious threshold, so ordinary verification codes, invoices and bank notices are not turned into warnings on their own.

The [SMS scam detection dataset](https://github.com/vinit9638/SMS-scam-detection-dataset) is a research reference, not a runtime dependency: its general spam/ham labels are not treated as phishing verdicts, and NOVA does not bundle its messages or a model trained on them. The linked repository does not include a license file, so its corpus is not redistributed here.

## Verdict policy

* **threat** – strong local evidence or a positive reputation hit.
* **suspicious** – multiple indicators, or a "suspicious" reputation result.
* **safe** – the local inspection completed with **zero** indicators, or a configured intelligence provider *positively cleared* the submission and no local indicators were found. "Safe" means "no known threat detected", never that external reputation was verified.
* **unknown** – the scan was incomplete, could not retrieve or read the content, or found only weak indicators.

When no provider is configured, every report states that external reputation was not verified. A provider's clean result can never erase local indicators, and a provider's malicious result always escalates. This is enforced in code (`resolveVerifiedSeverity`) and covered by tests.

## Threat intelligence configuration

Provider keys are optional. NOVA also checks the free OpenPhish community feed (refreshed every six hours), active domains from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT-licensed; refreshed every six hours), Cloudflare Security DNS and RDAP for public link scans. Phishing.Database indicators are matched against the exact scanned host/domain and raise a caution, not an automatic threat verdict; an unlisted domain is not considered clean. The feed is cached in memory and limited to 16 MiB. URLhaus offers a free community API and frequently refreshed feeds, but requires a free abuse.ch Auth-Key. Without a provider key, scans still use local analysis and available public feeds, and report when external reputation could not be verified.

NOVA's Phishing.Database integration uses its active-domain feed and retains the project's attribution: Mitchell Krog, Nissar Chababy, and Phishing.Database contributors. The feed is downloaded by the scanner service; submitted URLs are not sent to GitHub.

Create a `.env` file in the project root (loaded automatically, already git-ignored):

```bash
VIRUSTOTAL_API_KEY=your_key_here
GOOGLE_SAFE_BROWSING_API_KEY=your_key_here
URLHAUS_AUTH_KEY=your_free_abuse_ch_auth_key
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | none | Optional VirusTotal URL, domain and SHA-256 hash lookups; files themselves are never uploaded |
| `GOOGLE_SAFE_BROWSING_API_KEY` | none | Optional Google Safe Browsing URL lookups; API v4 is deprecated and non-commercial use only |
| `URLHAUS_AUTH_KEY` | none | Optional URLhaus URL/domain lookups; request a free community key at [auth.abuse.ch](https://auth.abuse.ch/) |
| `NOVA_HOST` | `127.0.0.1` | API bind address |
| `NOVA_PORT` | `8787` | API port |
| `NOVA_CORS_ORIGINS` | loopback Vite origins | Extra allowed browser origins |
| `NOVA_RATE_LIMIT` | `30` | Scans per minute per client |
| `NOVA_ALLOW_PRIVATE_TARGETS` | off | Test-only: allows loopback/private targets and arbitrary ports |

VirusTotal's personal API key has a low request quota and is subject to VirusTotal's terms; URLhaus's community API is free under its fair-use terms. Google Safe Browsing v4 is deprecated. Check each provider's current terms and eligibility before deploying; API access is not guaranteed to be free for every use case. NOVA never sends uploaded files or screenshots to these reputation endpoints: VirusTotal receives only file hashes, while configured URL/domain providers receive the submitted URL or domain. MalwareAnalyzer is separate and receives a file only after explicit per-scan consent.

On Render, add `URLHAUS_AUTH_KEY` under the service's Environment settings; never put provider secrets in frontend variables or commit them. An exact URL listed by URLhaus is treated as a threat even if it is now offline. A host-only match with only offline URLs remains a caution because it does not prove the submitted page itself is malicious.

## Tests

```bash
npm test
```

The tests use local fixtures and mocked reputation results; they do not need provider API keys.

Coverage:

* **`url-report.test.js`** – URL normalisation, SSRF address classification (IPv4/IPv6), registrable domains, typosquat detection, risk scoring, and verdict resolution (indicators win, unverified reputation is stated).
* **`link.test.js`** – local phishing page (external credential form, hidden iframe, obfuscated JS), clean page never reported without qualification, clean-reputation behaviour, malicious reputation escalation, SSRF rejection, redirect chain, non-HTML destination.
* **`file.test.js`** – YARA ruleset load, real EICAR detection with the correct SHA-256, synthetic PE with an RWX section, PDF JavaScript, macro-enabled OOXML, APK/IPA package markers, executable inside a ZIP, extension mismatch, obfuscated JS, no-indicator and provider-cleared results, invalid inputs.
* **`multipart.test.js`** – temporary upload spooling, cleanup and oversized-stream rejection.
* **`public-analysis.test.js`** – consented provider request shape, filename sanitization, size limit and rate-limit handling with mocked responses.
* **`message.test.js`** – phishing wording, benign text with no indicators, defanged links, provider-cleared `safe`, OCR of a synthetic phishing screenshot, empty/non-image rejection.
* **`api.test.js`** – health, structured errors, SSRF refusal, multipart file and message uploads, empty submissions, 404/405 handling.

The OCR fixture (`server/test/fixtures/phishing-screenshot.png`) is a generated image containing synthetic text; it is not a real screenshot.

## Security model and limits

* NOVA does not execute, emulate or sandbox uploaded content. Optional public-provider submission is a separate, explicit user choice.
* File uploads are temporarily written into a per-upload staging directory with generated names, then removed after scanning. Temporary storage is not a sandbox.
* SSRF protection on every outbound request, including redirects.
* Body-size, timeout, redirect, archive-expansion, YARA-ruleset and concurrency limits.
* YARA-X runs as WebAssembly inside the server process with a per-scan timeout.
* OCR runs locally in a Tesseract worker.

Known limitations:

* Static analysis cannot prove a file is harmless; packed or novel malware can evade the bundled rules.
* No local dynamic detonation, PE emulation or sandbox. Provider-side Android detonation is not guaranteed; iOS apps are not dynamically executed.
* APK/IPA checks are limited to selected ZIP entry names and package structure; manifests, signatures and app code are not fully analyzed.
* ZIP/OOXML is inspected structurally; RAR and 7z are recognised but not unpacked.
* OCR is English-only, depends on image quality, and its model is downloaded from the jsDelivr CDN the first time a screenshot is scanned (cached in memory for the process, not to disk). The screenshot is sent to the configured NOVA scanner service for OCR; extracted text is returned to the browser.
* Message detection uses deterministic wording, link and domain rules only. It downloads nothing, uses no AI provider and keeps the text inside the scan request.
* Threat intelligence is only as current as the configured provider; without keys, a no-indicator result is "no known threat detected", not a reputation-verified clean verdict.
* VirusTotal hash lookups are read-only (files are never uploaded to VirusTotal). MalwareAnalyzer receives samples only when the user explicitly consents.
* DNS uses the host resolver; domain-age data is only available through VirusTotal.
* Scans are rate-limited per client and not persisted.


## Join the community

NOVA is built in the open, and contributions are welcome from testers, developers, translators, designers, and security-minded reviewers.

- **[Start here: Community guide](COMMUNITY.md)** — choose a way to help, learn the contribution process, and understand safe testing rules.
- **[Browse open issues](https://github.com/mouadhhhallem/nova/issues)** — find a task, ask a question, or report a reproducible bug.
- **[Contributing guide](CONTRIBUTING.md)** — local setup, tests, and pull-request expectations.
- **[Security policy](SECURITY.md)** — report vulnerabilities privately.

New here? Start with [the community onboarding issue](https://github.com/mouadhhhallem/nova/issues/1). You do not need to be an expert to help.

NOVA is experimental. A clean scan is not a guarantee that a link or file is safe. Please use harmless test cases and never publish private data, credentials, or live malicious links in public issues.


## License

NOVA is distributed under the [MIT License](LICENSE). You may use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the software, subject to the license terms and preservation of the copyright and permission notice.

Third-party dependencies and external threat-intelligence services remain subject to their own licenses and terms. The MIT license for this repository does not grant rights to third-party services, datasets, trademarks, or content.
