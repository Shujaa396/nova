import { useRef, useState } from 'react'

interface UploadAreaProps {
  id: string
  label: string
  accept?: string
  hint: string
  buttonLabel?: string
  file: File | null
  error?: string
  onFileSelect: (file: File) => void
  onRemove: () => void
  previewUrl?: string | null
  disabled?: boolean
}

export function UploadArea({
  id,
  label,
  accept,
  hint,
  buttonLabel = 'Browse files',
  file,
  error,
  onFileSelect,
  onRemove,
  previewUrl,
  disabled = false,
}: UploadAreaProps) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)

  function openPicker() {
    if (disabled) return
    inputRef.current?.click()
  }

  function handlePickedFile(targetFile: File | undefined) {
    if (targetFile) {
      onFileSelect(targetFile)
    }
  }

  return (
    <div className="space-y-3">
      <label
        id={`${id}-label`}
        className="nova-mono block text-[10.5px] uppercase tracking-[0.08em] text-muted"
        htmlFor={id}
      >
        {label}
      </label>

      <div
        role="group"
        aria-labelledby={`${id}-label`}
        aria-describedby={error ? `${id}-hint ${id}-error` : `${id}-hint`}
        className={`rounded-2xl border border-dashed p-4 text-center transition sm:p-6 ${
          disabled
            ? 'cursor-not-allowed border-ink/10 bg-white/30 opacity-60'
            : dragging
              ? 'border-hot bg-hot-soft/40'
              : 'border-ink/20 bg-white/45 hover:border-hot/50'
        }`}
        onClick={openPicker}
        onDragOver={(event) => {
          event.preventDefault()
          if (disabled) return
          setDragging(true)
        }}
        onDragLeave={(event) => {
          event.preventDefault()
          setDragging(false)
        }}
        onDrop={(event) => {
          event.preventDefault()
          setDragging(false)
          if (disabled) return
          handlePickedFile(event.dataTransfer.files?.[0])
        }}
      >
        <div className="flex flex-col items-center justify-center gap-3">
          <svg className="h-8 w-8 text-hot" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path
              d="M12 16V4m0 0L7 9m5-5 5 5"
              stroke="currentColor"
              strokeWidth="1.7"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <rect x="4" y="14" width="16" height="6" rx="3" stroke="currentColor" strokeWidth="1.4" />
          </svg>
          <div>
            <p className="text-[15px] font-medium text-ink">Drag and drop here</p>
            <p id={`${id}-hint`} className="mt-1 text-[13px] text-body/70">{hint}</p>
          </div>
          <button
            type="button"
            disabled={disabled}
            onClick={(event) => {
              event.stopPropagation()
              openPicker()
            }}
            className="nova-mono inline-flex min-h-11 items-center justify-center rounded-full border border-ink/20 px-4 text-[11px] uppercase tracking-[0.06em] text-body transition hover:border-hot/60 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/40"
          >
            {buttonLabel}
          </button>
        </div>

        <input
          id={id}
          ref={inputRef}
          type="file"
          accept={accept}
          className="hidden"
          disabled={disabled}
          onChange={(event) => {
            handlePickedFile(event.target.files?.[0])
            event.currentTarget.value = ''
          }}
        />
      </div>

      {file && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-ink/10 bg-white/70 px-4 py-3">
          <p className="min-w-0 break-all text-[13px] text-ink">
            {file.name} <span className="text-body/55">({(file.size / 1024 / 1024).toFixed(2)} MB)</span>
          </p>
          <button
            type="button"
            disabled={disabled}
            onClick={onRemove}
            aria-label={`Remove ${file.name}`}
            className="nova-mono inline-flex min-h-11 min-w-11 items-center justify-center rounded-full px-3 text-[11px] uppercase tracking-[0.06em] text-body/80 transition hover:text-hot focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/40 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Remove
          </button>
        </div>
      )}

      {previewUrl && (
        <div className="overflow-hidden rounded-2xl border border-ink/10 bg-white/70">
          <img src={previewUrl} alt="Uploaded screenshot preview" className="max-h-80 w-full object-contain" />
        </div>
      )}

      {error && (
        <p id={`${id}-error`} className="text-[13px] text-[#c0261a]" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}
