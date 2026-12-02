interface ScanButtonProps {
  label: string
  loadingLabel?: string
  loading?: boolean
  onClick?: () => void
  type?: 'button' | 'submit'
  disabled?: boolean
  className?: string
}

export function ScanButton({
  label,
  loadingLabel = 'Scanning...',
  loading = false,
  onClick,
  type = 'button',
  disabled = false,
  className = '',
}: ScanButtonProps) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled || loading}
      className={`inline-flex min-h-11 shrink-0 items-center justify-center rounded-full bg-hot px-6 text-[13px] font-medium text-white transition duration-300 hover:-translate-y-0.5 hover:bg-[#f04f16] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/50 focus-visible:ring-offset-2 focus-visible:ring-offset-page disabled:cursor-not-allowed disabled:opacity-55 ${className}`}
    >
      {loading ? loadingLabel : label}
    </button>
  )
}
