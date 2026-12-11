# Contributing to NOVA

Thanks for helping make NOVA better! NOVA is a link, file and message scanner (React frontend, Node.js analysis backend). The project is young, so **small contributions matter a lot**, and you don't need to understand the whole codebase to help.

## Quick start (5 minutes)

```bash
git clone https://github.com/mouadhhhallem/nova.git
cd nova
npm install
npm run dev:full     # API on 127.0.0.1:8787 + Vite on 127.0.0.1:5173
npm test             # run the scanner test suite
```

## Where to start

- Browse [issues labelled `good first issue`](https://github.com/mouadhhhallem/nova/labels/good%20first%20issue). Each one is small and self-contained.
- Harder, higher-impact work is labelled [`help wanted`](https://github.com/mouadhhhallem/nova/labels/help%20wanted).
- Have your own idea? Open an issue first and describe it. See [ROADMAP.md](ROADMAP.md) for the direction.
- Comment "I'll take this" on an issue so nobody duplicates work. No permission needed.
- New to detection rules? Follow the [first detection rule walkthrough](docs/FIRST_DETECTION_RULE.md) for a verified, synthetic YARA-X example and its tests.

## How to submit a change

1. Fork the repo and create a branch: `git checkout -b fix/short-description`
2. Make your change. Keep it focused: one idea per pull request.
3. Add or update tests in `server/test/` when you change scanner behaviour.
4. Run `npm test` and `npm run build`. Both must pass.
5. Open a pull request and fill in the template. Draft PRs are welcome.

Small PRs get reviewed fastest. Documentation fixes, typos, tests and new detection rules are all real contributions.

## Project layout

| Path | What lives there |
| --- | --- |
| `src/` | React frontend |
| `server/src/` | Scanner API (Node.js, no framework) |
| `server/rules/nova.yar` | Bundled YARA-X rules |
| `server/test/` | Automated tests |
| `server/test-support/` | Synthetic fixtures used by tests |

## Ground rules (important for a security tool)

- **Never commit real malware, real phishing kits or real victim data.** Test fixtures must be synthetic (like the EICAR test string or generated files). PRs containing live samples will be closed.
- **Never commit API keys or secrets.** Use `.env` (git-ignored).
- **NOVA never executes scanned content.** Changes must keep that guarantee, along with the SSRF protections and size/time limits.
- **Verdict honesty:** "safe" means "no known threat detected", never "verified clean". A reputation provider's clean result must not erase local indicators.
- Prefer deterministic, explainable detection: every finding should say *why* it fired.
- Reporting a vulnerability in NOVA itself? See [SECURITY.md](SECURITY.md). Please don't open a public issue.

## Code style

- Match the surrounding code. Keep functions small and name things clearly.
- Write commit messages in the imperative: `Add QR-phishing wording rule`.
- Be kind in reviews. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Questions?

Open an issue titled `Question: ...`. No question is too small.
