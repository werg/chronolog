import { expect, it, vi } from 'vitest'
import { forwardSessionEvents } from './event-forwarder.js'
import { openMessages } from './log-ux.fixture.js'

function checkpoint() {
  let state: string | undefined
  return { load: () => state, save(value: string) { state = value } }
}

it('forwards from a read whose facts are not final yet, each delivery saying whether its write is, and closes the view', async () => {
  const { session } = await openMessages()
  try {
    const op = await session.write('messages', 'say', { text: 'early' })
    const read = await session.readView()
    const release = vi.fn(() => read.release())
    // A read resting on a fact not final yet: apps never wait for finality, and neither does an export
    const app = read.evidenceForDomain('app')!
    const evidence = { ...app, ordering: { ...app.ordering, state: 'provisional' as const, provisional: 1 } }
    vi.spyOn(session, 'readView').mockResolvedValueOnce({ ...read, evidenceForDomain: () => evidence, release })
    const stop = new AbortController()
    const delivered: { readonly id: string; readonly final: boolean; readonly finalized: boolean }[] = []
    const result = forwardSessionEvents({
      session, checkpoint: checkpoint(), topics: ['messages'], signal: stop.signal,
      project: event => ({ name: event.topic, payload: event.payload }),
      deliver(projected, event) { delivered.push({ id: event.id, final: event.final, finalized: projected.observation.finalized }); stop.abort(Error('delivered')) },
    })
    await expect(result).rejects.toThrow('delivered')
    expect(release).toHaveBeenCalledOnce()
    expect(delivered).toHaveLength(1)
    expect(delivered[0]).toMatchObject({ id: `${op.id}:0` })
    expect(delivered[0]!.finalized).toBe(delivered[0]!.final)
  } finally { await session.close() }
})

it('persists before delivery and retries the same event after an uncertain acknowledgment', async () => {
  const { session, open } = await openMessages()
  try {
    const first = await session.write('messages', 'say', { text: 'one' })
    await first.finalized()
    const reader = await open()
    const saved = checkpoint(), seen: string[] = []
    try {
      const pass = () => forwardSessionEvents({
        session: reader, checkpoint: saved, topics: ['messages'], limit: 1,
        project: event => ({ name: event.topic, payload: event.payload }),
        deliver(projected, event) {
          expect(saved.load()).toContain(event.id)
          expect(projected.observation.finalized).toBe(true)
          seen.push(event.id)
          throw new Error('lost-ack')
        },
      })
      await expect(pass()).rejects.toThrow('lost-ack')
      await expect(pass()).rejects.toThrow('lost-ack')
      expect(seen).toEqual([`${first.id}:0`, `${first.id}:0`])
    } finally { await reader.close() }
  } finally { await session.close() }
})

it('keeps acknowledged events across restarts and retracts a withdrawn projection', async () => {
  const { session } = await openMessages()
  try {
    await (await session.write('messages', 'say', { text: 'one' })).finalized()
    const saved = checkpoint(), deliveries: string[] = []
    const pass = async (include: boolean) => {
      const stop = new AbortController()
      let writes = 0
      const result = forwardSessionEvents({
        session, topics: ['messages'], signal: stop.signal,
        checkpoint: { load: saved.load, save(value) {
          saved.save(value)
          if (++writes === 2) stop.abort(Error('saved'))
        } },
        project: event => include ? { name: event.topic, payload: event.payload } : null,
        deliver: projection => { deliveries.push(projection.change) },
      })
      await expect(result).rejects.toThrow('saved')
    }
    await pass(true)
    await (await session.write('messages', 'say', { text: 'two' })).finalized()
    await pass(true)
    await pass(false)
    expect(deliveries).toEqual(['upsert', 'upsert', 'retract'])
  } finally { await session.close() }
})
