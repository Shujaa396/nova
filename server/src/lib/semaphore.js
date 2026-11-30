/**
 * Minimal counting gate used to bound how many heavy scans run at once.
 * A scan that cannot start immediately is rejected with SCANNER_BUSY rather
 * than queuing without limit.
 */
export function createGate(limit) {
  let active = 0
  return {
    get active() {
      return active
    },
    get limit() {
      return limit
    },
    tryEnter() {
      if (active >= limit) return false
      active += 1
      return true
    },
    leave() {
      active = Math.max(0, active - 1)
    },
  }
}

export async function withGate(gate, task, busyError) {
  if (!gate.tryEnter()) throw busyError()
  try {
    return await task()
  } finally {
    gate.leave()
  }
}
