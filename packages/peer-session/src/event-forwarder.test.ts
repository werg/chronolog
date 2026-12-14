import { expect, it, vi } from 'vitest'
import { forwardSessionEvents } from './event-forwarder.js'
import { openMessages } from './log-ux.fixture.js'

function checkpoint() {
  let state: string | undefined
  return { load: () => state, save(value: string) { state = value } }
}

it('refuses a provisional read before projection and closes the view', async () => {
  const { session } = await openMessages()
  try {
    const read = await session.readView()
    const release = vi.fn(() => read.release()), deliver = vi.fn(() => {})
    const project = vi.fn(() => null)
    const revision = { ...read.revision, basis: { state: 'provisional' as const } }
    vi.spyOn(session, 'readView').mockResolvedValueOnce({ ...read, revision, release })
    await expect(forwardSessionEvents({ session, checkpoint: checkpoint(), project, deliver })).rejects.toThrow('EVENT_FORWARDER_UNVERIFIED_READ')
    expect(release).toHaveBeenCalledOnce()
    expect(project).not.toHaveBeenCalled()
    expect(deliver).not.toHaveBeenCalled()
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
