import { generateSigningKeyPair } from '@chronolog/protocol'
import { describe, expect, it, vi } from 'vitest'
import { SignalChannel, type SignalSendOptions } from './index.js'

function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(done => { resolve = done })
  return { promise, resolve }
}

async function localChannel(options: { sendTimeoutMs?: number } = {}) {
  return new SignalChannel({ scope: 'dispatch-room', identity: await generateSigningKeyPair(),
    authorize: () => true, localEcho: true, ...options })
}

describe('explicit live-route dispatch completion', () => {
  it('preserves nonblocking local echo when the option is omitted or false', async () => {
    const channel = await localChannel(), entered = deferred(), release = deferred()
    const iterator = channel.subscribe()[Symbol.asyncIterator]()
    channel.attachRoute({ async trySend() { entered.resolve(); await release.promise; return true } })
    try {
      for (const options of [{}, { awaitDispatch: false }]) {
        const next = iterator.next()
        const sent = await channel.send('presence', 'local first', options)
        expect((await next).value).toEqual(sent)
      }
      await entered.promise
      // The route is still unsettled; both sends already completed locally.
    } finally { release.resolve(); await iterator.return?.(); channel.close() }
  })

  it('delivers locally immediately and serializes awaited asynchronous route handoffs through a final stopped state', async () => {
    const channel = await localChannel(), iterator = channel.subscribe()[Symbol.asyncIterator]()
    const gates = Array.from({ length: 3 }, () => ({ entered: deferred(), release: deferred() }))
    const frames: Uint8Array[] = []
    let attempts = 0
    channel.attachRoute({ async trySend(frame) {
      const gate = gates[attempts++]!
      gate.entered.resolve(); await gate.release.promise
      frames.push(frame); return true
    } })
    try {
      for (const [index, state] of ['starting', 'running', 'stopped'].entries()) {
        let completed = false
        const next = iterator.next()
        const sending = channel.send('presence', state, { awaitDispatch: true })
        void sending.then(() => { completed = true }, () => undefined)
        expect((await next).value?.payload).toBe(state)
        await gates[index]!.entered.promise
        expect(completed).toBe(false)
        expect(frames).toHaveLength(index)
        gates[index]!.release.resolve()
        expect((await sending).payload).toBe(state)
        expect(frames).toHaveLength(index + 1)
      }
      channel.close()
      const remote = new SignalChannel({ scope: 'dispatch-room', identity: await generateSigningKeyPair(), authorize: () => true })
      try {
        const received = []
        for (const frame of frames) received.push((await remote.receive(frame))?.payload)
        expect(received).toEqual(['starting', 'running', 'stopped'])
      } finally { remote.close() }
    } finally { for (const gate of gates) gate.release.resolve(); await iterator.return?.(); channel.close() }
  })

  it('requires a remote route without rolling back the already delivered local value', async () => {
    const channel = await localChannel(), iterator = channel.subscribe()[Symbol.asyncIterator]()
    try {
      const next = iterator.next()
      await expect(channel.send('presence', 'local only', { awaitDispatch: true })).rejects.toThrow('SIGNAL_ROUTE_UNAVAILABLE')
      expect((await next).value?.payload).toBe('local only')
      await expect(channel.send('presence', 'default remains local')).resolves.toMatchObject({ payload: 'default remains local' })
    } finally { await iterator.return?.(); channel.close() }
  })

  it('preserves replay protection after every route refuses a locally delivered value', async () => {
    const channel = await localChannel(), iterator = channel.subscribe()[Symbol.asyncIterator]()
    let frame!: Uint8Array, refused = true, retired = 0
    channel.attachRoute({ async trySend(bytes) { frame = bytes; return !refused }, close() { retired++ } })
    try {
      const next = iterator.next()
      await expect(channel.send('presence', 'refused', { awaitDispatch: true })).rejects.toThrow('SIGNAL_BACKPRESSURE')
      expect((await next).value?.payload).toBe('refused')
      expect(await channel.receive(frame)).toBeNull()
      expect(retired).toBe(0)
      refused = false
      await expect(channel.send('presence', 'fresh', { awaitDispatch: true })).resolves.toMatchObject({ payload: 'fresh' })
    } finally { await iterator.return?.(); channel.close() }
  })

  it('keeps slow-peer isolation when another route accepts the awaited handoff', async () => {
    const channel = await localChannel(), release = deferred()
    let slow = 0, healthy = 0
    channel.attachRoute({ async trySend() { slow++; await release.promise; return true } })
    channel.attachRoute({ async trySend() { await Promise.resolve(); healthy++; return true } })
    try {
      for (const state of ['running', 'stopped']) await channel.send('presence', state, { awaitDispatch: true })
      expect(healthy).toBe(2)
      expect(slow).toBe(1)
    } finally { release.resolve(); channel.close() }
  })

  it('cancels the awaited handoff while retaining local replay protection and the shared route', async () => {
    const channel = await localChannel(), entered = deferred(), release = deferred(), controller = new AbortController()
    const iterator = channel.subscribe()[Symbol.asyncIterator]()
    let frame!: Uint8Array, retired = 0
    channel.attachRoute({ async trySend(bytes) { frame = bytes; entered.resolve(); await release.promise; return true }, close() { retired++ } })
    try {
      const next = iterator.next(), sending = channel.send('presence', 'cancelled waiter', { awaitDispatch: true, signal: controller.signal })
      await entered.promise
      expect((await next).value?.payload).toBe('cancelled waiter')
      const reason = new Error('caller stopped waiting')
      const rejected = expect(sending).rejects.toBe(reason)
      controller.abort(reason); await rejected
      release.resolve()
      expect(await channel.receive(frame)).toBeNull()
      expect(retired).toBe(0)
    } finally { release.resolve(); await iterator.return?.(); channel.close() }
  })

  it('retains the dispatch deadline and retires a permanently unsettled route', async () => {
    vi.useFakeTimers()
    const channel = await localChannel({ sendTimeoutMs: 50 }), entered = deferred(), release = deferred()
    let retired = 0
    channel.attachRoute({ async trySend() { entered.resolve(); await release.promise; return true }, close() { retired++ } })
    try {
      const sending = channel.send('presence', 'bounded', { awaitDispatch: true })
      const rejected = expect(sending).rejects.toThrow('SIGNAL_SEND_TIMEOUT')
      await entered.promise
      await vi.advanceTimersByTimeAsync(50); await rejected
      expect(retired).toBe(1)
    } finally { release.resolve(); channel.close(); vi.useRealTimers() }
  })

  it('rejects non-boolean dispatch options before publishing or consuming a sequence', async () => {
    const channel = await localChannel()
    try {
      for (const value of [null, 1, 'true', [], {}]) {
        await expect(channel.send('presence', 'invalid', { awaitDispatch: value } as SignalSendOptions)).rejects.toThrow('SIGNAL_OPTIONS_INVALID')
      }
      expect((await channel.send('presence', 'first valid')).sequence).toBe(1)
    } finally { channel.close() }
  })
})
