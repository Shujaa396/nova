import { useState } from 'react'
import { LoadingState } from '../components/LoadingState'
import { ScanButton } from '../components/ScanButton'
import { ScanResults } from '../components/ScanResults'
import { ThreatDots } from '../components/ThreatDots'
import { UploadArea } from '../components/UploadArea'
import { errorMessage, scanFile } from '../lib/scanApi'
import type { ScanResult } from '../types'

const MAX_FILE_SIZE = 25 * 1024 * 1024
const allowedExtensions = ['.pdf', '.doc', '.docx', '.txt', '.zip', '.png', '.jpg', '.jpeg', '.exe', '.msi', '.js']

function hasAllowedExtension(fileName: string): boolean {
  const lowered = fileName.toLowerCase()
  return allowedExtensions.some((ext) => lowered.endsWith(ext))
}

export function FileScanner() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<ScanResult | null>(null)

  function handleFilePick(file: File) {
    if (!hasAllowedExtension(file.name)) {
      setError('Unsupported file type. Allowed: PDF, DOC/DOCX, TXT, ZIP, JPG/PNG, EXE, MSI, JS')
      return
    }

    if (file.size > MAX_FILE_SIZE) {
      setError('File is too large. Maximum size is 25 MB.')
      return
    }

    setError('')
    setResult(null)
    setSelectedFile(file)
  }

  async function runScan() {
    if (!selectedFile) {
      setError('Please upload a file before scanning.')
      return
    }

    setError('')
    setResult(null)
    setLoading(true)

    try {
      const report = await scanFile(selectedFile)
      setResult(report)
    } catch (scanError) {
      setError(errorMessage(scanError))
    } finally {
      setLoading(false)
    }
  }

  return (
    <section className="mx-auto w-full max-w-6xl px-5 pb-20 pt-12 sm:pt-16">
      <div className="grid items-start gap-10 md:grid-cols-[1.05fr_minmax(360px,0.95fr)]">
        <div>
          <p className="nova-mono text-[11px] uppercase tracking-[0.08em] text-body">File analysis</p>
          <h1 className="nova-serif mt-3 text-[clamp(34px,4.8vw,60px)] leading-[1.04] tracking-[-0.025em] text-ink">
            Know what&rsquo;s inside.
            <br />
            <em className="text-[#4b5058]">Before you open it.</em>
          </h1>
        </div>
        <p className="max-w-md text-[15px] leading-[1.6] text-body md:pt-8">
          Drop a document, archive, image or executable. Nova hashes it, identifies its real type and inspects the
          structure. The file never runs and never leaves memory.
        </p>
      </div>

      <div className="nova-panel mt-10 rounded-[26px] p-5 sm:p-7">
        <UploadArea
          id="file-upload"
          label="File upload"
          accept={allowedExtensions.join(',')}
          hint="PDF, Office, TXT, ZIP, JPG/PNG, EXE, MSI, JS · up to 25 MB"
          buttonLabel="Browse files"
          file={selectedFile}
          error={error}
          onFileSelect={handleFilePick}
          onRemove={() => {
            setSelectedFile(null)
            setResult(null)
            setError('')
          }}
        />

        <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-ink/10 pt-5">
          <ThreatDots severity={result?.severity ?? null} loading={loading} title="File identity" />
          <ScanButton label="Scan file" loadingLabel="Scanning file..." loading={loading} onClick={runScan} />
        </div>

        {loading && (
          <div className="mt-4">
            <LoadingState message="Hashing the file and inspecting its structure..." />
          </div>
        )}
      </div>

      {result && (
        <div className="mt-12">
          <ScanResults result={result} onBack={() => setResult(null)} />
        </div>
      )}
    </section>
  )
}
