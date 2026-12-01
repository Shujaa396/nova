export function Footer() {
  return (
    <footer className="border-t border-ink/10">
      <div className="mx-auto flex max-w-6xl flex-col gap-2 px-5 py-8 sm:flex-row sm:items-center sm:justify-between">
        <p className="nova-mono text-[10.5px] uppercase tracking-[0.08em] text-muted">
          NOVA · static analysis · nothing executed
        </p>
        <p className="text-[13px] text-body/70">
          Scan inputs go to NOVA&apos;s scanner. No model is downloaded and no page script is run.
        </p>
      </div>
    </footer>
  )
}
