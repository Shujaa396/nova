import { NavLink } from 'react-router-dom'

const items = [
  { to: '/', label: 'Link', end: true },
  { to: '/file-scanner', label: 'File' },
  { to: '/message-scanner', label: 'Message' },
]

export function Header() {
  return (
    <header className="sticky top-0 z-40 border-b border-ink/10 bg-page/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-6xl items-center gap-4 px-5 sm:gap-6">
        <NavLink to="/" className="flex items-center gap-2" aria-label="NOVA link scanner">
          <svg viewBox="0 0 19 23" className="h-[21px] w-[18px] text-hot" fill="currentColor" aria-hidden="true">
            <path d="M9.5 0C9.5 0 1.5 8.1 1.5 13.6a8 8 0 0 0 16 0C17.5 8.1 9.5 0 9.5 0Z" />
            <path
              d="M6.4 13.7c0 2.2 1.5 3.9 3.4 4.2"
              fill="none"
              stroke="#EEF0F2"
              strokeWidth="1.5"
              strokeLinecap="round"
            />
          </svg>
          <span className="text-[22px] font-semibold tracking-[-0.035em] text-ink">Nova</span>
        </NavLink>

        <nav className="ml-auto flex items-center gap-1" aria-label="Scanners">
          {items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `nova-mono rounded-full px-3 py-1.5 text-[11px] uppercase tracking-[0.06em] transition ${
                  isActive ? 'bg-hot-soft text-[#d9430f]' : 'text-body/75 hover:bg-ink/5 hover:text-ink'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        <span className="nova-mono hidden border-l border-ink/10 pl-4 text-[10.5px] uppercase tracking-[0.08em] text-muted sm:block">
          Static only
        </span>
      </div>
    </header>
  )
}
