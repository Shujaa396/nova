# NOVA Roadmap

NOVA is early: the current engine is roughly the first slice of the vision. This is where help is most welcome. Pick anything and open an issue or PR.

## Detection quality
- [ ] More message-scam patterns (QR-code phishing, delivery, crypto, job scams)
- [ ] Message scanning in more languages (Arabic, French, Spanish, ...)
- [ ] Broader brand and typosquat coverage
- [ ] More YARA-X rules with synthetic test fixtures
- [ ] Unpack and inspect RAR and 7z structure
- [ ] APK: decode manifest permissions and signing info

## Platform
- [ ] CI that runs tests on every pull request
- [ ] Dockerfile for easy self-hosting
- [ ] OpenAPI spec for the scanner API
- [ ] Linting and formatting setup

## Frontend
- [ ] Accessibility pass (keyboard, screen readers, colour-blind-friendly indicator)
- [ ] Internationalisation scaffolding
- [ ] Better error and loading states

## Docs and community
- [ ] Architecture diagram
- [ ] Contributor walkthrough: "add your first detection rule"
- [ ] Public list of known limitations and how to help fix them

See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.
