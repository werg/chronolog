import { beforeAll, describe, expect, it, vi } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import { LogService, LogSession, createLog, createLogIdentity } from '@chronolog/peer-session'
import type { DomainProgram, LogServiceApi } from '@chronolog/peer-session'

/**
 * Layer 3: a reader of a sequenced domain follows the signed statement chain. Whatever subset of
 * statement batches a service leaves out of its `pullAfter` answers (once, or every time), what the
 * reader holds is always a prefix of the history, never one with a batch skipped: a sync either
 * reaches the history the answers end at or reports a gap. Once the service answers in full it
 * converges.
 */
const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

type Pull = Awaited<ReturnType<LogService['pullAfter']>>
const BATCHES = 6

let service: LogService
let genesis: Awaited<ReturnType<typeof createLog>>
let owner: ReturnType<typeof createLogIdentity>
const history: string[] = []
let heights: number[] = []

beforeAll(async () => {
  service = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore() })
  owner = createLogIdentity({ accountId: 'acct:owner' })
  genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' as const }],
  })
  const writer = reader(service)
  for (let i = 0; i < BATCHES; i++) {
    const text = `batch-${i}`
    history.push(text)
    await writer.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { text } })
    await writer.syncWithHost()
  }
  heights = (await service.pullAfter(genesis.logId, 'feed', 0)).entries.map(e => e.statementHeight)
  expect(new Set(heights).size).toBe(BATCHES)
}, 120_000)

function reader(host: LogServiceApi): LogSession {
  return new LogSession({
    logId: genesis.logId,
    identity: owner,
    host,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [{ domain: 'feed', topic: 'notes', programHash: notes.hash, initialState: [] }],
  })
}

/** `service`, leaving `withheld` heights out of feed pulls (`times` answers each, then honestly). */
function withholding(withheld: ReadonlyMap<number, number>, alsoStatements: boolean): LogServiceApi {
  const left = new Map(withheld)
  return new Proxy(service, {
    get(target, key) {
      if (key === 'pullAfter') {
        return async (...args: Parameters<LogService['pullAfter']>): Promise<Pull> => {
          const answer = await target.pullAfter(...args)
          if (args[1] !== 'feed') return answer
          const now = new Set([...left].filter(([, n]) => n > 0).map(([h]) => h))
          for (const h of now) left.set(h, left.get(h)! - 1)
          return {
            ...answer,
            entries: answer.entries.filter(e => !now.has(e.statementHeight)),
            statements: alsoStatements ? answer.statements.filter(s => !now.has(s.height)) : answer.statements,
          }
        }
      }
      const value = Reflect.get(target, key, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

const texts = (s: LogSession) => (s.getEngine('feed').getTopicState('notes') as Array<{ text: string }>).map(n => n.text)

describe('log statement chain (Layer 3)', () => {
  it('finishes pagination when a pull reaches the old boot tip but the service now reports more', async () => {
    const session = reader(service)
    const feed = (await service.getStatement(genesis.logId, 'feed', heights[0]!))!
    const boot = await service.boot({ logId: genesis.logId })
    // Boot timed out on the delta; by the first paged pull newer writes have settled.
    const serve = vi.spyOn(service, 'boot').mockResolvedValueOnce({ ...boot, domainStatements: { ...boot.domainStatements, feed }, deltaEntries: { feed: [] } })
    const pull = service.pullAfter.bind(service)
    const pages = vi.spyOn(service, 'pullAfter').mockImplementation((id, domain, cursor) => pull(id, domain, cursor, { limit: 1 }))
    try {
      const { response } = await session.bootFromHost()
      expect((await session.syncWithHost(response)).rejected).toEqual([])
      expect(texts(session)).toEqual(history)
    } finally {
      pages.mockRestore()
      serve.mockRestore()
    }
  })

  it('a sync over withheld statement batches converges or reports a gap, never skipping one', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.tuple(fc.integer({ min: 0, max: BATCHES - 1 }), fc.constantFrom(1, 2, 100)), { maxLength: BATCHES }),
        fc.boolean(),
        async (picks, alsoStatements) => {
          const withheld = new Map(picks.map(([i, times]) => [heights[i]!, times] as const))
          const session = reader(withholding(withheld, alsoStatements))
          const res = await session.syncWithHost()
          const got = texts(session)
          // Always a prefix of the history
          expect(got).toEqual(history.slice(0, got.length))
          const gap = res.rejected.some(r => r.code === 'PULL_GAP')
          if (gap) expect(got.length).toBeLessThan(history.length)
          // Short without a report only by batches left out at the end of the answer (a reader
          // cannot tell those from batches not yet sequenced): never by one in the middle
          else for (let i = got.length; i < history.length; i++) expect(withheld.has(heights[i]!)).toBe(true)
          expect(res.rejected.filter(r => r.code !== 'PULL_GAP')).toEqual([])
          expect(session.divergence.statements).toEqual([])
          // Answers in full again (or the withholding ran out): it converges from where it stopped
          for (let i = 0; i < 200 && texts(session).length < history.length; i++) await session.syncWithHost()
          expect(texts(session)).toEqual(history)
          expect(session.divergence.statements).toEqual([])
        },
      ),
      { numRuns: 12 },
    )
  }, 300_000)
})
