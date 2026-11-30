interface LoadingStateProps {
  message?: string
}

export function LoadingState({ message = 'Working...' }: LoadingStateProps) {
  return (
    <div
      className="flex items-center gap-3 rounded-2xl border border-hot/20 bg-hot-soft/40 px-4 py-3 text-[13px] text-body"
      role="status"
      aria-live="polite"
    >
      <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-hot/25 border-t-hot" />
      <span>{message}</span>
    </div>
  )
}
