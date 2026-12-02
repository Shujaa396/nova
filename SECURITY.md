# Security Policy

NOVA is a security tool, so we take vulnerabilities in NOVA itself seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting instead:
Security tab > "Report a vulnerability".

Useful details: affected endpoint or component, steps to reproduce, and impact (for example SSRF bypass, resource exhaustion, parser crash).

## In scope

- SSRF protection bypasses in the link scanner
- Upload handling, temporary-file cleanup, archive-expansion limits
- Denial of service through crafted files or pages
- Anything that could cause NOVA to execute scanned content

## Please do not

- Commit real malware or live phishing kits to this repository. Use synthetic fixtures only.
- Test against systems you do not own.
