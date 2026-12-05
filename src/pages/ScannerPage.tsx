import { NavLink } from 'react-router-dom'
import { ScanConsole } from '../components/ScanConsole'
import type { ScanMode } from '../components/ScanConsole'
import { ThreatDots } from '../components/ThreatDots'

const COPY: Record<ScanMode, { title: [string, string]; blurb: string }> = {
  link: {
    title: ['Scan a link.', 'Read the dots.'],
    blurb:
      'Paste an address or upload a QR image to decode it locally. NOVA retrieves a confirmed URL, reads its structure and checks the domain — without opening it in your browser or running its scripts.',
  },
  file: {
    title: ['Scan a file.', 'Read the dots.'],
    blurb:
      'Drop a document, archive, image or executable. NOVA hashes it, identifies its real type and inspects the structure. The file never runs.',
  },
  message: {
    title: ['Scan a message.', 'Read the dots.'],
    blurb:
      'Paste a suspicious message or add a screenshot. NOVA reads the wording, extracts the links and explains the scam signals it finds — no model download.',
  },
}

const FACTS = [
  {
    label: 'Nothing executed',
    text: 'Links are fetched without a browser, files are parsed, never run, and message links are checked statically.',
  },
  {
    label: 'No model download',
    text: 'The verdict comes from deterministic rules on the scanner — no 80 MB model, no waiting on a local AI.',
  },
  {
    label: 'One clear answer',
    text: 'Every signal is weighed into a single verdict, with the evidence listed underneath instead of a black-box score.',
  },
]

export function ScannerPage({ mode }: { mode: ScanMode }) {
  const copy = COPY[mode]

  return (
    <section className="relative overflow-hidden">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-[420px] opacity-[0.55] nova-dotfield"
        aria-hidden="true"
      />

      <div className="relative mx-auto w-full max-w-6xl px-4 pb-14 pt-7 sm:px-5 sm:pb-20 sm:pt-16">
        <div className="grid items-end gap-5 lg:grid-cols-[1.15fr_minmax(320px,0.85fr)] lg:gap-8">
          <div>
            <h1 className="nova-serif text-[clamp(38px,5.4vw,68px)] leading-[0.98] tracking-[-0.03em] text-ink">
              {copy.title[0]}
              <br />
              <em className="text-[#4b5058]">{copy.title[1]}</em>
            </h1>
          </div>

          <div className="lg:pb-1">
            <p className="max-w-md text-[15px] leading-[1.6] text-body">{copy.blurb}</p>
            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 sm:mt-5">
              {['Static by design', 'No scripts run', 'No model download'].map((item) => (
                <div key={item} className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-hot" aria-hidden="true" />
                  <span className="nova-mono text-[9.5px] uppercase tracking-[0.08em] text-body/70">{item}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="relative mt-6 sm:mt-8">
          <ScanConsole mode={mode} />
        </div>

        <section className="mt-10 border-t border-ink/10 pt-7 sm:mt-12" aria-labelledby="dot-language">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h2
                id="dot-language"
                className="nova-serif text-[clamp(24px,3vw,34px)] leading-tight tracking-[-0.02em] text-ink"
              >
                One lit dot. One answer.
              </h2>
            </div>
            <p className="max-w-sm text-[13px] leading-[1.6] text-body/70">
              Three dots stay hollow until a scan resolves. The dot that lights is the verdict; the rest stay
              quiet on purpose.
            </p>
          </div>

          <div className="mt-5 grid gap-5 sm:grid-cols-3">
            <div className="flex items-start gap-3">
              <ThreatDots severity="safe" size="md" caption={false} />
              <div>
                <h3 className="text-[13.5px] font-semibold text-ink">Clear</h3>
                <p className="mt-1 text-[12.5px] leading-[1.55] text-body/70">
                  No dangerous indicator in what was inspected. Not a reputation-certified clean bill.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <ThreatDots severity="suspicious" size="md" caption={false} />
              <div>
                <h3 className="text-[13.5px] font-semibold text-ink">Caution</h3>
                <p className="mt-1 text-[12.5px] leading-[1.55] text-body/70">
                  Mixed or unverified signals. Read the findings before you trust the target.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-3">
              <ThreatDots severity="threat" size="md" caption={false} />
              <div>
                <h3 className="text-[13.5px] font-semibold text-ink">Danger</h3>
                <p className="mt-1 text-[12.5px] leading-[1.55] text-body/70">
                  High-confidence dangerous indicators. Do not open, pay, sign in or reply.
                </p>
              </div>
            </div>
          </div>
        </section>

        <section className="mt-10 grid gap-6 border-t border-ink/10 pt-7 sm:grid-cols-3" aria-label="How NOVA works">
          {FACTS.map((fact) => (
            <div key={fact.label}>
              <h2 className="text-[13.5px] font-semibold text-ink">{fact.label}</h2>
              <p className="mt-1.5 max-w-[65ch] text-[13px] leading-[1.6] text-body/70">{fact.text}</p>
            </div>
          ))}
        </section>

        <section className="mt-12" aria-labelledby="scan-targets">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2
                id="scan-targets"
                className="nova-serif text-[clamp(22px,2.6vw,30px)] leading-tight tracking-[-0.02em] text-ink"
              >
                Three inputs. One language.
              </h2>
            </div>
            <p className="nova-mono text-[9.5px] uppercase tracking-[0.08em] text-muted">
              Pick a target and scan
            </p>
          </div>

          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            {[
              {
                to: '/',
                label: 'URL',
                title: 'A link someone sent you',
                text: 'DNS, TLS, page structure, forms and look-alike domains.',
              },
              {
                to: '/file-scanner',
                label: 'File',
                title: 'A file you were asked to open',
                text: 'Documents, archives, images and installers parsed, never run.',
              },
              {
                to: '/message-scanner',
                label: 'Message',
                title: 'A message that feels off',
                text: 'Urgency, payment asks, links and the shape of the scam.',
              },
            ].map((target) => (
              <NavLink
                key={target.to}
                to={target.to}
                end={target.to === '/'}
                className="group rounded-2xl border border-ink/10 bg-white/45 p-5 transition hover:border-hot/40 hover:bg-white/75"
              >
                <div className="flex items-center justify-between">
                  <span className="nova-mono text-[9px] uppercase tracking-[0.1em] text-hot">
                    {target.label}
                  </span>
                  <span
                    className="text-[13px] text-body/45 transition group-hover:translate-x-0.5 group-hover:text-hot"
                    aria-hidden="true"
                  >
                    →
                  </span>
                </div>
                <h3 className="mt-3 text-[13.5px] font-semibold leading-5 text-ink">{target.title}</h3>
                <p className="mt-1 text-[12.5px] leading-[1.55] text-body/65">{target.text}</p>
              </NavLink>
            ))}
          </div>
        </section>
      </div>
    </section>
  )
}
