export interface MessageAiReview {
  verdict: 'phishing' | 'legitimate'
  phishingScore: number
}

export type MessageAiWorkerMessage =
  | { type: 'progress'; message: string }
  | { type: 'result'; review: MessageAiReview }
  | { type: 'error'; message: string }

export function reviewMessageLocally(
  text: string,
  onProgress: (message: string) => void,
): Promise<MessageAiReview> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./messageAi.worker.ts', import.meta.url), { type: 'module' })
    let settled = false

    const finish = (callback: () => void) => {
      if (settled) return
      settled = true
      worker.terminate()
      callback()
    }

    worker.onmessage = (event: MessageEvent<MessageAiWorkerMessage>) => {
      const message = event.data
      if (message.type === 'progress') {
        onProgress(message.message)
      } else if (message.type === 'result') {
        finish(() => resolve(message.review))
      } else {
        finish(() => reject(new Error(message.message)))
      }
    }

    worker.onerror = (event) => {
      finish(() => reject(new Error(event.message || 'The local AI worker failed.')))
    }

    worker.onmessageerror = () => {
      finish(() => reject(new Error('The local AI worker returned an unreadable response.')))
    }

    worker.postMessage({ text })
  })
}
