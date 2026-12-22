import { describe, expect, it } from 'vitest'
import { connectLogService, encodeLogWire } from './log-service.js'

/** A fetch whose body arrives in `parts`, `gapMs` apart, and errors when the call's signal aborts (as fetch does). */
function slowFetch(body: string, parts: number, gapMs: number, stallAfter = Number.POSITIVE_INFINITY) {
  return async (_input: string, init: RequestInit): Promise<Response> => {
    const bytes = new TextEncoder().encode(body)
    const size = Math.ceil(bytes.length / parts)
    let sent = 0
    let timer: ReturnType<typeof setTimeout> | undefined
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        init.signal?.addEventListener('abort', () => {
          clearTimeout(timer)
          controller.error(new DOMException('The operation was aborted', 'AbortError'))
        }, { once: true })
        const next = () => {
          if (sent >= stallAfter) return
          const part = bytes.subarray(sent * size, (sent + 1) * size)
          if (part.length === 0) { controller.close(); return }
          controller.enqueue(part)
          sent += 1
          timer = setTimeout(next, gapMs)
        }
        next()
      },
    })
    return new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } })
  }
}

describe('log service calls: the deadline counts silence, not size', () => {
  const answer = encodeLogWire({ result: { anchorKeyHex: 'ab'.repeat(16), padding: 'x'.repeat(4_000) } })

  it('finishes an answer that keeps arriving for longer than the deadline', async () => {
    // 8 parts 80 ms apart: about 600 ms in all, with a 250 ms deadline
    const client = connectLogService('http://service.test/log', { fetch: slowFetch(answer, 8, 80), timeoutMs: 250 })
    const started = Date.now()
    await expect(client.info()).resolves.toMatchObject({ anchorKeyHex: 'ab'.repeat(16) })
    expect(Date.now() - started).toBeGreaterThan(250)
  })

  it('fails an answer that stops arriving, after the deadline of silence', async () => {
    const client = connectLogService('http://service.test/log', { fetch: slowFetch(answer, 8, 40, 2), timeoutMs: 250 })
    await expect(client.info()).rejects.toThrow(/^LOG_SERVICE_TIMEOUT: info was silent for over 250 ms/u)
  })

  it('caps a refusal\'s Retry-After at 5 minutes', async () => {
    const refusing = (retryAfter: string) => connectLogService('http://service.test/log', {
      fetch: async () => new Response('{}', { status: 429, headers: { 'retry-after': retryAfter } }),
    })
    await expect(refusing('86400').info()).rejects.toMatchObject({ status: 429, retryAfterMs: 300_000 })
    await expect(refusing('3').info()).rejects.toMatchObject({ status: 429, retryAfterMs: 3_000 })
    await expect(refusing('soon').info()).rejects.toMatchObject({ status: 429, retryAfterMs: 0 })
  })
})

describe('log service calls: an error keeps what the host said', () => {
  const answering = (body: string, status: number) => connectLogService('http://service.test/log', { fetch: async () => new Response(body, { status }) })

  it('reads a string, a host\'s code and message, and an answer with neither', async () => {
    await expect(answering(encodeLogWire({ error: 'LOG_NOT_FOUND: no such log' }), 404).info()).rejects.toThrow(/^LOG_NOT_FOUND: no such log$/u)
    await expect(answering(encodeLogWire({ error: { code: 'disabled', message: 'This page is turned off' } }), 403).info()).rejects.toMatchObject({ code: 'disabled', message: 'disabled: This page is turned off' })
    await expect(answering(encodeLogWire({ error: { code: 'disabled', message: 'disabled' } }), 403).info()).rejects.toThrow(/^disabled$/u)
    await expect(answering(encodeLogWire({}), 500).info()).rejects.toThrow(/^LOG_SERVICE_ERROR: 500$/u)
  })
})
