import { MemoryBytesStore } from '@chronolog/records'
import { ANYONE } from '@chronolog/authority'
import { seedStandardModules, STANDARD_PROGRAMS } from '@chronolog/materializer/std-modules'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import type { BootResponse } from './log-session-types.js'
import { LogService } from './log-service-runtime.js'
import { notaryPolicy } from './log-anchors.js'

/** Every build has the standard programs, so a join's answer carries none of them: it says which it left out. */

const hashOf = (ref: string): string => ref.slice('cas:sha256-'.length)
const STANDARD = new Set(Object.values(STANDARD_PROGRAMS).map(({ ref }) => hashOf(ref)))

describe('a new device takes the standard programs from its own build', () => {
  it('is sent the page\'s own program alone, asks for none, and reads what the programs made', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().voterId, { quietMs: 2_500, intervalMs: 0 }), creator: owner,
      trustedIssuers: [host.identity.publicKeyHex], grants: [{ subject: ANYONE, role: 'writer', target: 'page' }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    const imports = await seedStandardModules(app.cas, ['chronolog/reducer'])
    const source = `import { defineReducer } from 'chronolog/reducer'
export default defineReducer({ initialState: [], commands: { add: { input: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'], additionalProperties: false },
  run: (state, { text }) => ({ state: [...state, text] }) } } })`
    const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode(source), [], 'public')}`
    expect((await app.session.bindTopic({ topic: 'notes', module, imports, initialState: [] })).ok).toBe(true)
    const wrote = await (await app.write('notes', 'add', { command: 'add', arguments: { text: 'before you came' } })).materialized()
    expect(wrote, JSON.stringify(wrote)).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    await app.close()

    const boots: BootResponse[] = [], asked: string[] = []
    const watched = new Proxy(host, {
      get(target, key) {
        const value = Reflect.get(target, key, target)
        if (typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          if (key === 'getContent') asked.push(...(args[0] as { hashes: readonly string[] }).hashes)
          const answer = await value.apply(target, args)
          if (key === 'boot') boots.push(answer as BootResponse)
          return answer
        }
      },
    })
    const device = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: watched, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await device.sync()
      expect(device.topic('notes')).toEqual(['before you came'])
      const [boot] = boots
      expect(boot!.content.map(node => node.hash)).toEqual([hashOf(module)])
      expect(boot!.omitted?.toSorted()).toEqual(Object.values(imports).map(hashOf).toSorted())
      expect(asked.filter(hash => STANDARD.has(hash))).toEqual([])
    } finally {
      await device.close()
    }
  }, 60_000)
})
