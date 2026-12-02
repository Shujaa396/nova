# Contributor paths

There are useful ways to help NOVA at every experience level. Pick one small task, comment on the matching issue, and ask questions before taking on a large change.

## I can test but don't code yet

- Try the [live scanner](https://mouadhhhallem.github.io/nova/) with harmless examples.
- Report confusing wording, broken layouts, keyboard problems, or reproducible bugs.
- Include browser, operating system, steps to reproduce, expected behavior, and actual behavior.
- Never include passwords, private files, personal messages, or live malicious URLs.

Start with [the community onboarding issue](https://github.com/mouadhhhallem/nova/issues/1) or the [scan-result clarity task](https://github.com/mouadhhhallem/nova/issues/11).

## I'm new to open source

Good first tasks:
- [Arabic and French synthetic message fixtures](https://github.com/mouadhhhallem/nova/issues/2)
- [API usage examples](https://github.com/mouadhhhallem/nova/issues/13)
- [Architecture documentation](https://github.com/mouadhhhallem/nova/issues/8)
- [Local development troubleshooting guide](https://github.com/mouadhhhallem/nova/issues/10)
- [Accessibility review](https://github.com/mouadhhhallem/nova/issues/6)

## I work on frontend or UX

- Review accessible labels, focus states, responsive behavior, and result explanations.
- Help make unknown, incomplete, suspicious, and no-indicator states distinct.
- See [accessibility](https://github.com/mouadhhhallem/nova/issues/6) and [result clarity](https://github.com/mouadhhhallem/nova/issues/11).

## I work on backend, testing, or security

- Help add deterministic CI checks: [issue #7](https://github.com/mouadhhhallem/nova/issues/7).
- Improve synthetic evaluation coverage: [issue #9](https://github.com/mouadhhhallem/nova/issues/9).
- Review dependency and secret scanning practices: [issue #12](https://github.com/mouadhhhallem/nova/issues/12).
- Explore QR-code URL extraction: [issue #3](https://github.com/mouadhhhallem/nova/issues/3).
- Explore static APK metadata inspection: [issue #4](https://github.com/mouadhhhallem/nova/issues/4).

Security contributions should be defensive, reproducible, and scoped. Do not submit malware, exploit payloads, live phishing destinations, or instructions for attacking real systems.

## I work on languages or documentation

- Help plan Arabic RTL and French localization: [issue #14](https://github.com/mouadhhhallem/nova/issues/14).
- Improve the API specification: [issue #5](https://github.com/mouadhhhallem/nova/issues/5).
- Improve JavaScript and Python API examples: [issue #13](https://github.com/mouadhhhallem/nova/issues/13).

## Before opening a pull request

1. Comment on the issue and wait for maintainer confirmation if the task is substantial.
2. Read [CONTRIBUTING.md](CONTRIBUTING.md).
3. Keep changes focused and add tests where practical.
4. Run the relevant tests and build locally.
5. Explain what changed and what you tested in the pull request.

NOVA is experimental. Static analysis cannot prove a file or URL harmless. Be precise about limitations and uncertainty.
