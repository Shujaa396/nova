# Local Development and Troubleshooting Guide

This guide explains how to set up NOVA locally, run the application, execute tests, build for production, and troubleshoot common development issues.

## 1. Prerequisites

Before starting, make sure you have:

- Node.js installed.
- npm installed (included with Node.js).
- Git installed.
- A terminal and a code editor.

You can check your installed versions with:

```bash
node --version
npm --version
git --version
```

## 2. Clone and Install

Clone the repository and enter its directory:

```bash
git clone https://github.com/mouadhhhallem/nova.git
cd nova
```

Install the dependencies using the lockfile:

```bash
npm ci
```

`npm ci` installs the exact dependency versions recorded in `package-lock.json`.

## 3. Run NOVA Locally

### Recommended: Run the full application

Start both the frontend and backend:

```bash
npm run dev:full
```

The application uses these local addresses:

- Frontend: http://127.0.0.1:5173/
- Scanner API: http://127.0.0.1:8787

The Vite development server proxies `/api` requests to the local scanner API.

Keep the terminal running while using the application. Press `Ctrl + C` to stop the development servers.

### Run the frontend separately

```bash
npm run dev
```

This starts only the Vite frontend. The scanner API must be started separately.

### Run the backend separately

```bash
npm run server
```

This starts the scanner API.

The `npm run scanner` command also starts the same API.

## 4. Available npm Commands

| Command | Purpose |
|---|---|
| `npm ci` | Install locked dependencies |
| `npm run dev:full` | Start frontend and backend |
| `npm run dev` | Start frontend only |
| `npm run server` | Start scanner API |
| `npm run scanner` | Start scanner API |
| `npm test` | Run scanner tests |
| `npm run test:scanners` | Run scanner test suite |
| `npm run build` | Type-check and build frontend |
| `npm run preview` | Preview the production frontend build |
| `npm start` | Start the production server |

## 5. Running Tests

Run the complete test suite:

```bash
npm test
```

The test command runs the Node.js test runner against the scanner tests in `server/test/`.

The tests cover areas such as:

- File scanning
- Link scanning
- Message analysis
- QR code detection
- API endpoints
- OCR processing
- Security and input validation

The tests use local fixtures and mocked reputation results. Provider API keys are not required to run the test suite.

## 6. Production Build

To check TypeScript and create a production frontend build:

```bash
npm run build
```

The generated frontend files are placed in the `dist/` directory.

To start the production application after building:

```bash
npm start
```

## 7. Environment Configuration and API Keys

NOVA supports optional environment variables for configuring the scanner API and external threat intelligence providers.

| Variable | Purpose |
|---|---|
| `NOVA_HOST` | Scanner API host |
| `NOVA_PORT` | Scanner API port |
| `PORT` | Alternative port setting |
| `NOVA_ALLOW_PRIVATE_TARGETS` | Allows private destinations when set to `1` (use only in controlled testing) |
| `NOVA_CORS_ORIGINS` | Configures allowed CORS origins |
| `NOVA_RATE_LIMIT` | Configures the API rate limit |
| `VIRUSTOTAL_API_KEY` | VirusTotal provider credentials |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing credentials |
| `URLHAUS_AUTH_KEY` | URLhaus authentication |
| `NOVA_DISABLE_PUBLIC_INTEL` | Disables public threat intelligence when set to `1` |

Keep `NOVA_ALLOW_PRIVATE_TARGETS` disabled during normal development and deployment. Only enable it when specifically required for controlled testing.

The scanner API reads provider credentials from backend environment variables.

**Security reminders:**

- Never commit API keys, passwords, or other secrets.
- Never expose provider credentials through frontend variables such as `VITE_*`.
- Do not paste real API keys into GitHub issues or pull requests.
- The repository's `.gitignore` includes `.env` and `server/.env`.

The application can run without provider credentials, but threat intelligence results may remain unverified.

For a public frontend deployment, `VITE_API_BASE_URL` can be used to configure the API origin at build time:

```bash
VITE_API_BASE_URL=https://your-service.onrender.com npm run build
```

This variable represents the API address, not a secret.

## 8. Common Troubleshooting

### Error: `tsc: command not found`

This usually means the project dependencies are missing or were not installed correctly.

Run:

```bash
npm ci
```

Then retry:

```bash
npm run build
```

### Error: Cannot find module

A dependency may be missing from `node_modules`.

Run:

```bash
npm ci
```

Then retry the command that failed.

### Frontend loads but API requests fail

Make sure the scanner API is running.

For local development, the full application can be started with:

```bash
npm run dev:full
```

Check that the frontend and backend are using their expected local ports.

### Port is already in use

Another process may already be using the port required by the frontend or backend.

Stop the other development process before restarting NOVA.

### Threat intelligence is not configured

This message can appear when provider credentials have not been configured.

The application can still run without these credentials. However, results that require external reputation verification may remain unverified.

### Build or test commands fail after changing dependencies

Try reinstalling the dependencies from the lockfile:

```bash
npm ci
```

Then run:

```bash
npm test
npm run build
```

## 9. Important Development Notes

- Do not commit real malware, phishing kits, or real victim data.
- Use synthetic fixtures for testing.
- Never commit API keys or other secrets.
- Uploaded content is not executed by the scanner.
- Run both `npm test` and `npm run build` before submitting a pull request.

For additional contribution instructions, refer to [CONTRIBUTING.md](../CONTRIBUTING.md).
