import { afterEach, expect, it, vi } from 'vitest'
import { createBrowserWasiRunLane } from './reducer-host-browser.js'

const url = 'https://page.example/worker.js'
const proved = { t: 'proved', value: { made: true } }

/** What a run worker does for a proof: it says that it is ready, and answers. */
class FakeWorker {
  static made: FakeWorker[] = []
  readonly listeners = new Map<string, ((event: { readonly data?: unknown }) => void)[]>()
  ended = false
  constructor(readonly href: string, readonly options: { readonly name: string }) {
    FakeWorker.made.push(this)
    queueMicrotask(() => { this.say({ t: 'ready' }) })
  }
  addEventListener(type: string, listener: (event: { readonly data?: unknown }) => void): void { this.listeners.set(type, [...this.listeners.get(type) ?? [], listener]) }
  set onmessage(listener: (event: { readonly data?: unknown }) => void) { this.addEventListener('message', listener) }
  say(data: unknown): void { for (const listener of this.listeners.get('message') ?? []) listener({ data }) }
  postMessage(message: { readonly t: string }): void { if (message.t === 'prove') queueMicrotask(() => { this.say(proved) }) }
  terminate(): void { this.ended = true }
}

afterEach(() => { vi.unstubAllGlobals(); FakeWorker.made = [] })

it('a run lane whose code loads with its first use proves on a worker of its own, and has nothing to end before', async () => {
  vi.stubGlobal('Worker', FakeWorker)
  const lane = createBrowserWasiRunLane({ url }), going = new AbortController(), gone = AbortSignal.abort(new Error('stopped'))
  lane.trimIdle?.()
  lane.close()
  await expect(lane.prove(new Uint8Array(1), gone)).rejects.toThrow('stopped')
  expect(FakeWorker.made).toEqual([])
  expect(await lane.prove(new Uint8Array(1), going.signal)).toEqual(proved.value)
  expect(FakeWorker.made.map(({ href, options, ended }) => [href, options.name, ended])).toEqual([[url, 'chronolog-reducer:run', true]])
})

it('a warm run lane ends its idle worker when it is closed', async () => {
  vi.stubGlobal('Worker', FakeWorker)
  const lane = createBrowserWasiRunLane({ url })
  await lane.warm?.()
  expect(FakeWorker.made.map(({ ended }) => ended)).toEqual([false])
  lane.close()
  await vi.waitFor(() => { expect(FakeWorker.made.map(({ ended }) => ended)).toEqual([true]) })
})
