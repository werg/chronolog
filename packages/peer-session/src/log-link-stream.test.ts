import { bytesToHex, equalBytes, principalOf } from '@chronolog/canonical'
import type { PeerFrameLane } from '@chronolog/records'
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { answerStreamLink, callStreamLink, randomLinkSession, readTwinSession, signTwinSession, type LinkByteStream, type StreamLink, type StreamLinkOptions } from './log-link-stream.js'
import { createLogIdentity } from './log-session.js'

/** The link of `log-link.ts` over a plain byte stream: who gets in, and what somebody in between can do. */

type Identity = StreamLinkOptions['identity']
const LOG = '1'.repeat(64)
let alice: Identity, bob: Identity, eve: Identity
beforeAll(() => { alice = createLogIdentity(); bob = createLogIdentity(); eve = createLogIdentity() })

const opened: { close(): void }[] = []
afterEach(() => { for (const one of opened.splice(0)) one.close() })

/** What one side sends is cut into frames for `tap`, and into odd pieces for the other side. */
type Tap = (frame: Uint8Array, nth: number) => Uint8Array[]
interface End extends LinkByteStream { readonly sent: Uint8Array[]; readonly closed: boolean }
function pipe(taps: { readonly caller?: Tap; readonly called?: Tap } = {}): { readonly caller: End; readonly called: End } {
  const make = (tap: Tap | undefined) => {
    const queue: Uint8Array[] = [], sent: Uint8Array[] = []
    let wake: (() => void) | null = null, closed = false
    return {
      sent, tap,
      get closed() { return closed },
      close: () => { closed = true; wake?.() },
      put(bytes: Uint8Array) {
        sent.push(bytes)
        for (const out of tap === undefined ? [bytes] : tap(bytes, sent.length - 1)) for (let at = 0; at < out.length; at += 700) queue.push(out.slice(at, at + 700))
        wake?.()
      },
      async *read() {
        for (;;) {
          while (queue.length > 0) yield queue.shift()!
          if (closed) return
          await new Promise<void>(resolve => { wake = resolve })
        }
      },
    }
  }
  const there = make(taps.caller), back = make(taps.called)
  const close = (): void => { there.close(); back.close() }
  const end = (out: typeof there, from: typeof there): End => ({ sent: out.sent, get closed() { return out.closed }, async send(bytes) { if (out.closed) throw new Error('test:closed'); out.put(bytes) }, chunks: () => from.read(), close })
  const ends = { caller: end(there, back), called: end(back, there) }
  opened.push(ends.caller)
  return ends
}

const as = (identity: Identity, more: Partial<StreamLinkOptions> = {}): StreamLinkOptions => ({ logId: LOG, identity, session: randomLinkSession(), provenWithinMs: 2_000, ...more })
const everybody = (): boolean => true
async function linked(taps: Parameters<typeof pipe>[0] = {}, more: Partial<StreamLinkOptions> = {}) {
  const ends = pipe(taps)
  const [a, b] = await Promise.all([callStreamLink(ends.caller, bob.publicKeyHex, as(alice, more)), answerStreamLink(ends.called, id => id === principalOf(alice.publicKeyHex), as(bob, more))])
  return { a, b, ends }
}
/** How each side ends: the code it failed with, or `open`. */
async function outcome(taps: Parameters<typeof pipe>[0], called = as(bob, { provenWithinMs: 300 }), caller = as(alice, { provenWithinMs: 300 })): Promise<{ caller: string; called: string }> {
  const ends = pipe(taps), code = (link: Promise<StreamLink>) => link.then(() => 'open', (error: { code?: string; message: string }) => error.code ?? error.message)
  const [a, b] = await Promise.all([code(callStreamLink(ends.caller, bob.publicKeyHex, caller)), code(answerStreamLink(ends.called, everybody, called))])
  return { caller: a, called: b }
}
async function take(lane: PeerFrameLane, n: number): Promise<Uint8Array[]> {
  const out: Uint8Array[] = []
  for await (const frame of lane.frames()) { out.push(frame); if (out.length === n) break }
  return out
}
const text = (value: string): Uint8Array => new TextEncoder().encode(value)
const gone = (link: StreamLink): Promise<void> => link.signal.aborted ? Promise.resolve() : new Promise(done => link.signal.addEventListener('abort', () => done(), { once: true }))

describe('a link over a byte stream', () => {
  it('proves both keys and carries both lanes, whatever pieces the stream comes in', async () => {
    const { a, b, ends } = await linked()
    expect([a.peer, b.peer, a.caller, b.caller]).toEqual([bob, alice].map(k => principalOf(k.publicKeyHex)).concat([true, false] as never))
    expect(a.peerSession).not.toBe(b.peerSession)
    const big = new Uint8Array(1_048_576).fill(7)
    const all = Promise.all([take(b.facts, 3), take(b.notes, 1), take(a.facts, 1)])
    await a.facts.send(text('payment one'))
    await a.notes.send(text('address'))
    await a.facts.send(big)
    await a.facts.send(new Uint8Array(0))
    await b.facts.send(text('back'))
    const [[one, two, three], ...rest] = await all
    expect([one, equalBytes(two!, big), three, rest]).toEqual([text('payment one'), true, new Uint8Array(0), [[text('address')], [text('back')]]])
    expect(ends.caller.sent.some(frame => Buffer.from(frame).includes('payment one'))).toBe(false)
    a.close()
    await gone(b)
    await expect(b.facts.send(text('late'))).rejects.toMatchObject({ code: 'LINK_STREAM_CLOSED' })
    expect(await take(b.facts, 1)).toEqual([])
  })

  it('takes only the key it called, and only keys the called side admits, for this log', async () => {
    const ends = pipe()
    const wrong = await Promise.allSettled([callStreamLink(ends.caller, bob.publicKeyHex, as(alice)), answerStreamLink(ends.called, everybody, as(eve))])
    expect(wrong.map(one => (one as PromiseRejectedResult).reason.code)).toEqual(['LINK_STREAM_HELLO_OTHER', 'LINK_STREAM_CLOSED'])
    // Known by its address only: whoever greets there is looked up, and then has to prove it
    const found = (keys: Identity[]) => (id: string) => keys.find(one => principalOf(one.publicKeyHex) === id)?.publicKeyHex ?? null
    const byAddress = async (keys: Identity[], who: Identity) => {
      const ends = pipe(), [link] = await Promise.allSettled([callStreamLink(ends.caller, found(keys), as(alice)), answerStreamLink(ends.called, everybody, as(who))])
      return link.status === 'fulfilled' ? link.value.peer : (link.reason as { code: string }).code
    }
    expect(await byAddress([bob, eve], eve)).toBe(principalOf(eve.publicKeyHex))
    expect(await byAddress([bob], eve)).toBe('LINK_STREAM_NOT_ADMITTED')
    expect(await byAddress([bob], { publicKeyHex: bob.publicKeyHex, signingSeed: eve.signingSeed })).toBe('LINK_STREAM_SIGNATURE_INVALID')
    const other = pipe(), refused = await Promise.allSettled([callStreamLink(other.caller, bob.publicKeyHex, as(eve)), answerStreamLink(other.called, id => id === principalOf(alice.publicKeyHex), as(bob))])
    expect(refused.map(one => (one as PromiseRejectedResult).reason.code)).toEqual(['LINK_STREAM_CLOSED', 'LINK_STREAM_NOT_ADMITTED'])
    expect(other.called.closed).toBe(true)
    expect(await outcome({}, as(bob, { logId: '2'.repeat(64) }))).toEqual({ caller: 'LINK_STREAM_CLOSED', called: 'LINK_STREAM_HELLO_OTHER' })
    // Somebody who says they are Alice, without her key
    expect(await outcome({}, as(bob), as({ publicKeyHex: alice.publicKeyHex, signingSeed: eve.signingSeed }))).toEqual({ caller: 'LINK_STREAM_CLOSED', called: 'LINK_STREAM_SIGNATURE_INVALID' })
    // Or Bob
    expect(await outcome({}, as({ publicKeyHex: bob.publicKeyHex, signingSeed: eve.signingSeed }))).toEqual({ caller: 'LINK_STREAM_SIGNATURE_INVALID', called: 'LINK_STREAM_CLOSED' })
  })

  it('takes nothing twice: an offer, an answer or a whole call played again', async () => {
    const { ends } = await linked()
    const [offer] = ends.caller.sent, [, answer] = ends.called.sent
    expect(await outcome({ caller: (frame, nth) => nth === 0 ? [offer!] : [frame] })).toEqual({ caller: 'LINK_STREAM_CLOSED', called: 'LINK_STREAM_HELLO_OTHER' })
    expect(await outcome({ called: (frame, nth) => nth === 1 ? [answer!] : [frame] })).toEqual({ caller: 'LINK_STREAM_HELLO_OTHER', called: 'LINK_STREAM_CLOSED' })
    // With the session's own greeting too, somebody without the keys gets no further than that
    const again = pipe(), called = answerStreamLink(again.called, everybody, as(bob, { provenWithinMs: 300 }))
    for (const frame of ends.caller.sent) await again.caller.send(frame)
    await expect(called).rejects.toMatchObject({ code: 'LINK_STREAM_HELLO_OTHER' })
  })

  it('one changed bit anywhere before it is open, and it never opens', async () => {
    const { ends } = await linked()
    const flips = (side: 'caller' | 'called', nth: number): number[] => {
      const { length } = ends[side].sent[nth]!
      return [4, 5, 40, ...Array.from({ length: 12 }, (_, i) => 60 + Math.floor((length - 61) * i / 11))].filter(at => at < length)
    }
    for (const [side, nth] of [['called', 0], ['caller', 0], ['called', 1], ['caller', 1]] as const) {
      for (const at of flips(side, nth)) {
        const ended = await outcome({ [side]: (frame: Uint8Array, n: number) => { if (n !== nth) return [frame]; const other = frame.slice(); other[at]! ^= 1; return [other] } })
        expect(ended.called, `${side} ${nth} byte ${at}`).not.toBe('open')
        // Its own first record is the last thing the caller waits for: what became of it, it learns from the closing
        if (side !== 'caller' || nth !== 1) expect(ended.caller, `${side} ${nth} byte ${at}`).not.toBe('open')
      }
    }
  }, 60_000)

  it('ends on both sides wherever it is cut, and does not wait for ever for what never comes', async () => {
    for (const [side, nth] of [['called', 0], ['caller', 0], ['called', 1], ['caller', 1]] as const) {
      const cut = pipe({ [side]: (frame: Uint8Array, n: number) => { if (n < nth) return [frame]; if (n === nth) queueMicrotask(() => cut.caller.close()); return n === nth ? [frame.slice(0, 9)] : [] } })
      const [a, b] = await Promise.allSettled([callStreamLink(cut.caller, bob.publicKeyHex, as(alice)), answerStreamLink(cut.called, everybody, as(bob))])
      expect(b.status, `${side} ${nth}`).toBe('rejected')
      if (a.status === 'fulfilled') await gone(a.value)
    }
    // Whose time is up first cuts it, for the other too
    expect(Object.values(await outcome({ called: () => [] }))).toContain('LINK_STREAM_NOT_PROVEN')
    const huge = Uint8Array.of(0xff, 0xff, 0xff, 0xff)
    expect((await outcome({ caller: () => [huge] })).called).toBe('LINK_STREAM_FRAME_INVALID')
    const over = new AbortController(), ends = pipe(), waiting = callStreamLink(ends.caller, bob.publicKeyHex, as(alice, { signal: over.signal }))
    over.abort()
    await expect(waiting).rejects.toMatchObject({ code: 'LINK_STREAM_CLOSED' })
    await expect(callStreamLink(pipe().caller, bob.publicKeyHex, as(alice, { signal: over.signal }))).rejects.toMatchObject({ code: 'LINK_STREAM_CLOSED' })
  })

  it('closes when a record is changed, repeated, swapped or left out, and gives nobody what came after', async () => {
    const attacks: Record<string, (records: Uint8Array[]) => Uint8Array[]> = {
      changed: ([one, two, three]) => { const other = two!.slice(); other[other.length - 1]! ^= 1; return [one!, other, three!] },
      repeated: ([one, two, three]) => [one!, one!, two!, three!],
      swapped: ([one, two, three]) => [two!, one!, three!],
      'left out': ([, two, three]) => [two!, three!],
    }
    for (const [name, attack] of Object.entries(attacks)) {
      const held: Uint8Array[] = []
      const { a, b } = await linked({ caller: (frame, nth) => { if (nth < 2) return [frame]; held.push(frame); return held.length === 3 ? attack(held) : [] } })
      const got: Uint8Array[] = [], reading = (async () => { for await (const frame of b.facts.frames()) got.push(frame) })()
      for (const part of ['one', 'two', 'three']) await a.facts.send(text(part)).catch(() => undefined)
      await expect(reading, name).rejects.toMatchObject({ name: 'LinkError' })
      expect(got, name).toEqual(name === 'changed' || name === 'repeated' ? [text('one')] : [])
      await gone(a)
    }
  })

  it('notices who went away without a word, and leaves alone who is only quiet', async () => {
    const quiet = await linked({}, { quietMs: 40, goneMs: 200 })
    await new Promise(done => setTimeout(done, 500))
    expect([quiet.a.signal.aborted, quiet.b.signal.aborted]).toEqual([false, false])
    expect(await quiet.a.alive(1_000)).toBe(true)

    let cable = true
    const cut = await linked({ caller: frame => cable ? [frame] : [], called: frame => cable ? [frame] : [] }, { quietMs: 40, goneMs: 200 })
    cable = false
    await Promise.all([gone(cut.a), gone(cut.b)])

    cable = true
    const asked = await linked({ called: frame => cable ? [frame] : [] })
    cable = false
    expect(await asked.a.alive(50)).toBe(false)
    expect(asked.a.signal.aborted).toBe(true)
    expect(await asked.a.alive(50)).toBe(false)
  })

  it('waits for its own slow reader and does not take that for the other side being gone', async () => {
    const { a, b } = await linked({}, { quietMs: 30, goneMs: 90 })
    const sending = Promise.all([a.facts.send(text('one')), a.facts.send(text('two'))])
    await new Promise(done => setTimeout(done, 70))
    expect(b.signal.aborted).toBe(false)
    expect(await take(b.facts, 2)).toEqual([text('one'), text('two')])
    await sending
  })
})

describe('one key in two processes', () => {
  it('is said by the one that still runs, naming the other, and by nobody else', () => {
    const [older, newer] = [randomLinkSession(), randomLinkSession()], key = alice.publicKeyHex
    const said = signTwinSession(alice, LOG, older, newer)
    expect(readTwinSession(said, LOG, key)).toEqual({ session: older, other: newer })
    expect(readTwinSession(said, LOG, bob.publicKeyHex)).toBeNull()
    expect(readTwinSession(said, '2'.repeat(64), key)).toBeNull()
    expect(readTwinSession(signTwinSession({ publicKeyHex: key, signingSeed: eve.signingSeed }, LOG, older, newer), LOG, key)).toBeNull()
    for (const at of [10, 40, said.length - 1]) { const other = said.slice(); other[at]! ^= 1; expect(readTwinSession(other, LOG, key)).toBeNull() }
    expect(readTwinSession(said.slice(0, -1), LOG, key)).toBeNull()
    expect(() => signTwinSession(alice, LOG, older, older)).toThrow('LINK_STREAM_SESSION_INVALID')
    expect(bytesToHex(said)).not.toContain(bytesToHex(alice.signingSeed))
  })
})
