import { MemoryBytesStore } from '@chronolog/records'
import { signStatement, type DomainProgram, type DomainSettlementStatement } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createNotificationView,
  generateEpochKey,
  groupEpoch,
  type LogPrincipalIdentity,
  type LogServiceApi,
} from './log-session.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

type Pull = Awaited<ReturnType<LogService['pullAfter']>>

/**
 * A service in front of `service` whose answers a test tampers with: `pull` rewrites a
 * `pullAfter` answer, `entriesByFactIds` may throw for a domain.
 */
function tampering(service: LogService) {
  const hooks: {
    pull?: (domain: string, answer: Pull) => Pull
    entriesByFactIds?: (domain: string) => void
    failPull?: boolean
  } = {}
  const host = new Proxy(service, {
    get(target, key) {
      if (key === 'pullAfter') {
        return async (...args: Parameters<LogService['pullAfter']>) => {
          if (hooks.failPull === true) {
            hooks.failPull = false
            throw new Error('NETWORK_GLITCH')
          }
          const answer = await target.pullAfter(...args)
          return hooks.pull !== undefined ? hooks.pull(args[1], answer) : answer
        }
      }
      if (key === 'getEntriesByFactIds') {
        return (...args: Parameters<LogService['getEntriesByFactIds']>) => {
          hooks.entriesByFactIds?.(args[1])
          return target.getEntriesByFactIds(...args)
        }
      }
      const value = Reflect.get(target, key, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  }) as unknown as LogServiceApi
  return { host, hooks }
}

/** A log with one public domain; the owner writes `texts`, one statement each. */
async function feedLog(texts: readonly string[]) {
  const sequencer = createLogIdentity({ accountId: 'svc' })
  const service = new LogService({ identity: sequencer, store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' as const }],
  })
  const session = (host: LogServiceApi, store?: MemoryBytesStore) => {
    const options = {
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      programs: [notes],
      initialBindings: [{ domain: 'feed', topic: 'notes', programHash: notes.hash, initialState: [] }],
      ...(store !== undefined ? { store } : {}),
    }
    return store !== undefined ? LogSession.open(options) : Promise.resolve(new LogSession(options))
  }
  const writer = await session(service)
  const write = async (text: string) => {
    await writer.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { text } })
    expect((await writer.syncWithHost()).pushedCount).toBe(1)
  }
  for (const t of texts) await write(t)
  return { service, sequencer, genesis, session, write }
}

const texts = (s: LogSession) => (s.getEngine('feed').getTopicState('notes') as Array<{ text: string }>).map(n => n.text)

/** Leave every entry and statement of `height` out of `feed` pulls. */
const withholding = (height: number) => (domain: string, answer: Pull): Pull =>
  domain !== 'feed'
    ? answer
    : { ...answer, entries: answer.entries.filter(e => e.statementHeight !== height), statements: answer.statements.filter(s => s.height !== height) }

describe('log session statement chain', () => {
  it('re-pulls a statement batch a service leaves out, and never skips past it', async () => {
    const { service, session } = await feedLog(['one', 'two', 'three'])
    const { host, hooks } = tampering(service)
    const heightOfTwo = (await service.pullAfter((await session(service)).logId, 'feed', 0)).entries[1]!.statementHeight

    // Left out once: the same sync pulls again from the last verified position and gets it all
    let left = 1
    hooks.pull = (domain, answer) => (domain === 'feed' && left-- > 0 ? withholding(heightOfTwo)(domain, answer) : answer)
    const once = await session(host)
    const first = await once.syncWithHost()
    expect(first.rejected).toEqual([])
    expect(texts(once)).toEqual(['one', 'two', 'three'])
    expect(once.divergence.statements).toEqual([])

    // Left out on every answer: the reader stops before it and says so, and does not read 'three'
    hooks.pull = withholding(heightOfTwo)
    const reader = await session(host)
    const stuck = await reader.syncWithHost()
    expect(stuck.rejected.map(r => r.code)).toEqual(['PULL_GAP'])
    expect(texts(reader)).toEqual(['one'])
    expect(reader.isSettled('feed', reader.exportNegentropyItems('feed')[0]!.id)).toBe(true)
    expect(reader.divergence).toEqual({ statements: [], authority: [] })

    // A failed request is no divergence either
    hooks.failPull = true
    await expect(reader.syncWithHost()).rejects.toThrow('NETWORK_GLITCH')
    expect(reader.divergence.statements).toEqual([])

    // Once the service answers in full, the reader goes on from where it stopped
    delete hooks.pull
    const healed = await reader.syncWithHost()
    expect(healed.rejected).toEqual([])
    expect(texts(reader)).toEqual(['one', 'two', 'three'])
    expect(reader.chainTipOf('feed')?.to).toBe(3)
  })

  it('takes no fact under an id the service made up', async () => {
    const { service, session } = await feedLog(['one', 'two'])
    const { host, hooks } = tampering(service)
    const honest = (await service.pullAfter((await session(service)).logId, 'feed', 0)).entries
    const firstId = honest[0]!.factId
    // The second entry claims the first one's id: a reader keying by it would overwrite 'one'
    hooks.pull = (domain, answer) =>
      domain !== 'feed' ? answer : { ...answer, entries: answer.entries.map(e => (e.position === 2 ? { ...e, factId: firstId } : e)) }
    const reader = await session(host)
    const res = await reader.syncWithHost()
    expect(res.rejected.map(r => r.code)).toEqual(['PULL_GAP'])
    expect(texts(reader)).toEqual(['one'])
    expect(reader.exportNegentropyItems('feed').map(i => i.id)).toEqual([firstId])

    delete hooks.pull
    expect((await reader.syncWithHost()).rejected).toEqual([])
    expect(texts(reader)).toEqual(['one', 'two'])
    expect(new Set(reader.exportNegentropyItems('feed').map(i => i.id))).toEqual(new Set(honest.map(e => e.factId)))
  })

  it('surfaces a statement that conflicts with one it verified, stops that domain, and keeps the chain across a restart', async () => {
    const { service, sequencer, session, write } = await feedLog(['one', 'two'])
    const { host, hooks } = tampering(service)
    const store = new MemoryBytesStore()
    const reader = await session(host, store)
    expect((await reader.syncWithHost()).rejected).toEqual([])
    const tip = reader.chainTipOf('feed')!
    expect(tip.to).toBe(2)

    // The sequencer signs a second statement at the verified height
    const { signatures: _signatures, ...body } = tip.statement
    const forgedBody = { ...body, time: body.time + 1 }
    const forged: DomainSettlementStatement = { ...forgedBody, signatures: [signStatement(forgedBody, sequencer.publicKey, sequencer.signingSeed)] }
    const forging = (domain: string, answer: Pull): Pull =>
      domain !== 'feed' ? answer : { ...answer, statements: answer.statements.map(s => (s.height === tip.height ? forged : s)) }
    hooks.pull = forging
    await write('three')
    const res = await reader.syncWithHost()
    expect(res.rejected.map(r => r.code)).toEqual(['DOMAIN_DIVERGED'])
    expect(reader.divergence.statements).toEqual([
      expect.objectContaining({ domain: 'feed', height: tip.height, kind: 'conflict', verifiedHash: tip.hash }),
    ])
    expect(texts(reader)).toEqual(['one', 'two'])

    // The domain no longer advances, whatever the service answers next
    delete hooks.pull
    expect((await reader.syncWithHost()).rejected.map(r => r.code)).toEqual(['DOMAIN_DIVERGED'])
    expect(texts(reader)).toEqual(['one', 'two'])

    // A restarted session keeps the verified tip and catches the same conflict again
    await reader.flush()
    const restarted = await session(host, store)
    expect(restarted.chainTipOf('feed')?.hash).toBe(tip.hash)
    hooks.pull = forging
    expect((await restarted.syncWithHost()).rejected.map(r => r.code)).toEqual(['DOMAIN_DIVERGED'])
    expect(restarted.divergence.statements.map(d => d.kind)).toEqual(['conflict'])
  })

  it('routes each notice to the domain of its group, and keeps a notice whose processing failed for the next poll', async () => {
    const service = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const pilot = createLogIdentity({ accountId: 'acct:pilot' })
    const groupA = 'a'.repeat(64)
    const groupB = 'b'.repeat(64)
    const keyA = generateEpochKey()
    const keyB = generateEpochKey()
    const genesis = await createLog(service, {
      creator: alice,
      domains: [
        { domain: 'chat', label: groupA, isDefaultDomain: true, topics: ['messages'], order: 'arrival' as const },
        { domain: 'ops', label: groupB, isDefaultDomain: false, topics: ['alerts'], order: 'arrival' as const },
      ],
      initialGroups: [groupEpoch(groupA, keyA), groupEpoch(groupB, keyB)],
    })
    await admitPrincipal(service, genesis.logId, { admitter: alice, principalHex: pilot.publicKeyHex, role: 'writer' })
    const mentions = createNotificationView('mentions-v1', fact =>
      fact.parts.flatMap(p => {
        const text = p.kind === 'command' ? (p.input as { text?: unknown }).text : undefined
        return typeof text === 'string' ? [...text.matchAll(/@([a-z]+)/gu)].map(m => `@${m[1]!}`) : []
      }),
    )
    const { host, hooks } = tampering(service)
    const peer = (who: LogPrincipalIdentity, via: LogServiceApi) => {
      const s = new LogSession({
        logId: genesis.logId,
        identity: who,
        host: via,
        domains: genesis.domains,
        programs: [notes],
        initialBindings: [
          { domain: 'chat', topic: 'messages', programHash: notes.hash, initialState: [] },
          { domain: 'ops', topic: 'alerts', programHash: notes.hash, initialState: [] },
        ],
      })
      s.setGroupKey(groupA, 1, keyA)
      s.setGroupKey(groupB, 1, keyB)
      s.registerNotificationView(mentions, { active: true })
      return s
    }
    const aliceS = peer(alice, service)
    const pilotS = peer(pilot, host)
    await pilotS.subscribeNotices({ group: groupA, selectors: ['@pilot'], layer1Wakeups: false })
    await pilotS.subscribeNotices({ group: groupB, selectors: ['@pilot'], layer1Wakeups: false })
    await aliceS.authorCommand({ domain: 'chat', topic: 'messages', command: 'add', input: { text: 'hi @pilot' } })
    await aliceS.authorCommand({ domain: 'ops', topic: 'alerts', command: 'add', input: { text: 'disk full @pilot' } })
    expect((await aliceS.syncWithHost()).pushedCount).toBe(2)

    // The second domain's lookup fails once: the first notice is processed, the second stays queued
    let failures = 1
    hooks.entriesByFactIds = domain => {
      if (domain === 'ops' && failures-- > 0) throw new Error('NETWORK_GLITCH')
    }
    const first = await pilotS.pollAndVerifyNotices()
    expect(first.acceptedNotices).toHaveLength(1)
    expect(first.failedNotices).toEqual([expect.objectContaining({ reason: 'NETWORK_GLITCH' })])

    // Next poll: the notice of the second domain (found in its own domain, not the first) is accepted
    const second = await pilotS.pollAndVerifyNotices()
    expect(second.acceptedNotices).toHaveLength(1)
    expect(second.failedNotices).toEqual([])
    expect(second.flaggedBadNotices).toEqual([])

    // Both were acknowledged: nothing comes again
    const third = await pilotS.pollAndVerifyNotices()
    expect(third.acceptedNotices).toEqual([])
    expect(third.failedNotices).toEqual([])
  })
})
