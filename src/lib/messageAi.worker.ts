import { AutoModelForSequenceClassification, AutoTokenizer, Tensor } from '@huggingface/transformers'
import type { MessageAiWorkerMessage } from './messageAi'

const MODEL_ID = 'Project-Bastion/phishing-email-classifier'
const MAX_TOKENS = 256

let tokenizer: Awaited<ReturnType<typeof AutoTokenizer.from_pretrained>> | null = null
let model: Awaited<ReturnType<typeof AutoModelForSequenceClassification.from_pretrained>> | null = null

function send(message: MessageAiWorkerMessage) {
  self.postMessage(message)
}

self.onmessage = async (event: MessageEvent<{ text: string }>) => {
  try {
    if (!tokenizer || !model) {
      send({
        type: 'progress',
        message: 'Loading the public AI model. First use downloads about 86 MB to your browser.',
      })
      const progress_callback = (progress: { status: string; progress?: number }) => {
        if (progress.status === 'progress_total' && typeof progress.progress === 'number') {
          send({
            type: 'progress',
            message: `Downloading the local AI model (${Math.round(progress.progress)}%).`,
          })
        }
      }

      const [loadedTokenizer, loadedModel] = await Promise.all([
        AutoTokenizer.from_pretrained(MODEL_ID, { progress_callback }),
        AutoModelForSequenceClassification.from_pretrained(MODEL_ID, { dtype: 'q8', progress_callback }),
      ])
      tokenizer = loadedTokenizer
      model = loadedModel
    }

    const encoded = tokenizer(event.data.text, { truncation: true, max_length: MAX_TOKENS })
    const tokenIds = Array.from(encoded.input_ids.data, Number)
    if (tokenIds.length >= MAX_TOKENS) {
      tokenIds[tokenIds.length - 1] = tokenizer.sep_token_id
    }

    const shape = [1, tokenIds.length]
    const input_ids = new Tensor('int64', BigInt64Array.from(tokenIds, BigInt), shape)
    const attention_mask = new Tensor('int64', new BigInt64Array(tokenIds.length).fill(1n), shape)
    const output: { logits?: { data?: ArrayLike<number | bigint> } } = await model.forward({
      input_ids,
      attention_mask,
    })
    const logits = output.logits?.data
    if (!logits || logits.length < 2) {
      throw new Error('The AI model returned an invalid classification result.')
    }

    const margin = Number(logits[1]) - Number(logits[0])
    const phishingScore = 1 / (1 + Math.exp(-margin))
    if (!Number.isFinite(phishingScore)) {
      throw new Error('The AI model returned a non-finite score.')
    }

    send({
      type: 'result',
      review: {
        verdict: margin > 0 ? 'phishing' : 'legitimate',
        phishingScore,
      },
    })
  } catch (error) {
    send({
      type: 'error',
      message: error instanceof Error ? error.message : String(error),
    })
  }
}
