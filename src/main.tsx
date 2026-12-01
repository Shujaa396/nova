import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { HashRouter } from 'react-router-dom'
import App from './App'
import { warmEngine } from './lib/scanApi'
import './index.css'

warmEngine()
window.setInterval(warmEngine, 5 * 60_000)
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') warmEngine()
})

createRoot(document.getElementById('app')!).render(
  <StrictMode>
    <HashRouter>
      <App />
    </HashRouter>
  </StrictMode>,
)
