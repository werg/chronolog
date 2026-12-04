import fc from 'fast-check'
import { expect, it } from 'vitest'
import { generateSigningKeyPair } from '@chronolog/protocol'
import { SignalChannel } from '@chronolog/signals'

function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(done => { resolve = done })
  return { promise, resolve }
}

/** Layer 3: route refusal/cancellation cannot masquerade as handoff or erase local replay protection. */
it('preserves local observations and exact authenticated remote order across adversarial awaited dispatch outcomes', async () => {
  const [identity, remoteIdentity] = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair()])
  await fc.assert(fc.asyncProperty(
    fc.array(fc.constantFrom('accept', 'refuse', 'cancel'), { minLength: 1, maxLength: 6 }),
    async outcomes => {
      const sender = new SignalChannel({ scope: 'dispatch-property', identity, authorize: () => true, localEcho: true })
      const remote = new SignalChannel({ scope: 'dispatch-property', identity: remoteIdentity, authorize: () => true })
      const local = sender.subscribe()[Symbol.asyncIterator]()
      const received: unknown[] = [], expected: unknown[] = []
      let attempt!: { outcome: string; entered: ReturnType<typeof deferred>; release: ReturnType<typeof deferred>; frame?: Uint8Array }
      let retired = 0
      sender.attachRoute({ async trySend(frame, { signal }) {
        const current = attempt
        current.frame = frame; current.entered.resolve()
        await current.release.promise
        signal.throwIfAborted()
        if (current.outcome === 'refuse') return false
        const verified = await remote.receive(frame)
        received.push(verified?.payload)
        return true
      }, close() { retired++ } })
      try {
        // A final accepted stopped state must be handed off before the owner can close.
        for (const [index, outcome] of [...outcomes, 'accept'].entries()) {
          attempt = { outcome, entered: deferred(), release: deferred() }
          const controller = new AbortController(), payload = { index, active: index < outcomes.length }
          let settled = false
          const next = local.next(), sending = sender.send('presence', payload, { awaitDispatch: true, signal: controller.signal })
          void sending.then(() => { settled = true }, () => { settled = true })
          expect((await next).value?.payload).toEqual(payload)
          await attempt.entered.promise
          expect(settled).toBe(false)
          if (outcome === 'cancel') {
            const reason = new Error('cancel generated waiter')
            const rejected = expect(sending).rejects.toBe(reason)
            controller.abort(reason); attempt.release.resolve(); await rejected
          } else {
            attempt.release.resolve()
            if (outcome === 'refuse') await expect(sending).rejects.toThrow('SIGNAL_BACKPRESSURE')
            else { expect((await sending).payload).toEqual(payload); expected.push(payload) }
          }
          expect(await sender.receive(attempt.frame!)).toBeNull()
          if (outcome === 'accept') expect(await remote.receive(attempt.frame!)).toBeNull()
          expect(retired).toBe(0)
        }
        expect(received).toEqual(expected)
        expect(received.at(-1)).toEqual({ index: outcomes.length, active: false })
        sender.close()
      } finally { attempt?.release.resolve(); sender.close(); remote.close(); await local.return?.() }
    },
  ), { seed: 20261212, numRuns: 20 })
})
