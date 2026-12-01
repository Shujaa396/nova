import { NavLink } from 'react-router-dom'
import logo from '../assets/nova-wordmark.png'

const items = [
  { to: '/', label: 'URL', end: true },
  { to: '/file-scanner', label: 'File' },
  { to: '/message-scanner', label: 'Message' },
]

export function Header() {
  return (
    <header className="sticky top-0 z-40 border-b border-ink/10 bg-page/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-6xl items-center gap-4 px-5 sm:gap-6">
        <NavLink to="/" className="flex items-center gap-2.5" aria-label="NOVA scanner">
          <img src={logo} alt="NOVA" className="h-[21px] w-auto sm:h-[23px]" />
          <span className="flex items-center gap-[3px]" aria-hidden="true">
            <span className="h-[5px] w-[5px] rounded-full bg-hot" />
            <span className="h-[5px] w-[5px] rounded-full border border-ink/30" />
            <span className="h-[5px] w-[5px] rounded-full border border-ink/30" />
          </span>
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
