/** Which program a log runs, for somebody outside of it (docs/SHOWN.md §8). */
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { checkBinding, decodeShownBinding, encodeShownBinding, type ExpectedBinding, type ShownBinding } from './shown-binding.js'

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })
const PROGRAM = (n: number) => `export default { reduce(state) { return { ok: true, state: { ...state, by: ${n} } } } }`

async function page() {
  const owner = createLogIdentity(), service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 }), creator: owner, trustedIssuers: [service.publicKeyHex],
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes', 'tasks', 'other'] }],
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  await app.sync()
  const module = async (n: number) => 'cas:sha256-' + await app.cas.put(utf8(PROGRAM(n)), [], 'public')
  /** Shown again until it is what was awaited: a change is final only after a while. */
  const shows = async (topic: string, ready: (then: ReturnType<typeof checkBinding>) => boolean = () => true): Promise<ShownBinding> => {
    for (let i = 0; i < 100; i++) {
      await app.sync()
      const said = await app.showBinding(topic)
      if (said !== null && ready(checkBinding(said, { log: genesis.logId, topic }))) return said
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    throw new Error('it was not shown in time')
  }
  return { log: genesis.logId, app, module, shows }
}
const refusal = (said: ShownBinding, expect: ExpectedBinding): string => { try { checkBinding(said, expect); return 'ok' } catch (error) { return (error as { code: string }).code } }

describe('a binding shown outside its log', () => {
  it('names the program with its configuration, for each topic that was bound with it', async () => {
    const { log, app, module, shows } = await page(), one = await module(1)
    expect(await app.session.bindTopic({ domain: 'app', topic: ['notes', 'tasks'], module: one, initialState: { secret: 'what it starts with' }, config: { most: 3 } })).toMatchObject({ ok: true })
    for (const topic of ['notes', 'tasks']) {
      const said = await shows(topic), then = checkBinding(said, { log, topic, module: one })
      expect(then).toMatchObject({ domain: 'app', revision: 0, sealed: false, weight: 1, program: { module: one, exportName: 'default', config: { most: 3 } } })
      expect(then.programHash).toBe(app.session.authority!.latest().registers.bindingOf(topic)!.programHash)
      expect(new TextDecoder().decode(said.program) + JSON.stringify(said.shown, (_, v: unknown) => (v instanceof Uint8Array ? new TextDecoder().decode(v) : v))).not.toContain('what it starts with')
    }
    await expect(app.showBinding('other')).rejects.toMatchObject({ code: 'UNKNOWN_TOPIC' })
  }, 30_000)

  it('is refused for another log, topic or program, and with anything in it changed', async () => {
    const { log, app, module, shows } = await page(), one = await module(1), two = await module(2)
    await app.session.bindTopic({ domain: 'app', topic: 'notes', module: one, initialState: {} })
    await app.session.bindTopic({ domain: 'app', topic: 'tasks', module: two, initialState: {} })
    const notes = await shows('notes'), tasks = await shows('tasks'), part = notes.shown.rows[0]!, want = { log, topic: 'notes' }
    expect(refusal(notes, { ...want, module: one })).toBe('ok')
    const bytes = encodeShownBinding(notes)
    expect(checkBinding(decodeShownBinding(bytes), want)).toEqual(checkBinding(notes, want))
    for (const wrong of [bytes.slice(1), bytes.slice(0, -1), new Uint8Array(), utf8('{}')]) expect(() => decodeShownBinding(wrong)).toThrow('BINDING_FORMAT')
    expect(refusal(notes, { ...want, module: two })).toBe('BINDING_PROGRAM')
    expect(refusal(notes, { ...want, log: 'ab'.repeat(32) })).toBe('BINDING_LOG')
    expect(refusal(tasks, want)).toBe('BINDING_TOPIC')
    // Another topic's proof under this topic's name, and another program's bytes beside this one's proof
    expect(refusal({ ...tasks, topic: 'notes' }, want)).toBe('BINDING_TOPIC')
    expect(refusal({ ...notes, program: tasks.program }, want)).toBe('BINDING_PROGRAM')
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, rows: part.rows.slice(0, 2) }] } }, want)).toBe('BINDING_FORMAT')
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, root: part.root.map(b => b ^ 1) }] } }, want)).toBe('BINDING_PROOF')
    expect(refusal({ ...notes, shown: { ...notes.shown, keys: [] } }, want)).toBe('BINDING_PROOF')
    // The rows of a domain that anybody may write do not speak for the authority
    expect(refusal({ ...notes, shown: { ...notes.shown, rows: [{ ...part, of: [(part.of as readonly [Uint8Array, string])[0], 'app'] }] } }, want)).toBe('BINDING_LOG')
    expect(bytesToHex((part.of as readonly [Uint8Array, string])[0])).toBe(log)
    expect((part.of as readonly [Uint8Array, string])[1]).toBe(AUTHORITY_DOMAIN)
  }, 30_000)

  it('says since when the program is the same, and that a seal keeps it so', async () => {
    const { log, app, module, shows } = await page(), want = { log, topic: 'notes' }
    await app.session.bindTopic({ domain: 'app', topic: 'notes', module: await module(1), initialState: {} })
    const first = checkBinding(await shows('notes'), want)
    await app.rebindTopic({ topic: 'notes', module: await module(2) })
    const second = await shows('notes', then => then.revision === 1), then = checkBinding(second, want)
    expect(then.sinceMs).toBeGreaterThan(first.sinceMs)
    expect(refusal(second, { ...want, unchangedSinceMs: then.sinceMs })).toBe('ok')
    expect(refusal(second, { ...want, unchangedSinceMs: first.sinceMs })).toBe('BINDING_CHANGED')
    expect(refusal(second, { ...want, throughMs: then.throughMs + 1 })).toBe('BINDING_OLD')
    expect(refusal(second, { ...want, sealed: true })).toBe('BINDING_OPEN')
    expect(await app.session.submitAuthority([{ relation: 'seal', action: 'bind', resource: 'notes' }])).toMatchObject({ ok: true })
    const last = await shows('notes', then => then.sealed)
    expect(refusal(last, { ...want, sealed: true, unchangedSinceMs: then.sinceMs })).toBe('ok')
  }, 30_000)
})
