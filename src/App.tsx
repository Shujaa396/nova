import { Navigate, Route, Routes } from 'react-router-dom'
import { Footer } from './components/Footer'
import { Header } from './components/Header'
import { FileScanner } from './pages/FileScanner'
import { LinkScanner } from './pages/LinkScanner'
import { ScreenshotMessageScanner } from './pages/ScreenshotMessageScanner'

export default function App() {
  return (
    <div className="flex min-h-screen flex-col bg-page text-ink">
      <Header />
      <main className="flex-1">
        <Routes>
          <Route path="/" element={<LinkScanner />} />
          <Route path="/link-scanner" element={<Navigate to="/" replace />} />
          <Route path="/file-scanner" element={<FileScanner />} />
          <Route path="/message-scanner" element={<ScreenshotMessageScanner />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
      <Footer />
    </div>
  )
}
