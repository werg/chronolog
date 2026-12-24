import { written } from '../../peer-session/src/entries.fixture.js'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import {
  LogService,
  createLog,
  createLogIdentity,
  familyRootOf,
  type DomainLogGenesis,
} from '@chronolog/peer-session'

/**
 * Layer 3: union merges across a fork family (docs/FORKS.md). Whatever tree of copies and whatever
 * target a command fact names, the service admits it to a log as itself exactly when the target
 * covers that log: its own `log`, its `lineage` (the log or the log it was copied from) or, for a
 * `family` command, its home (the copy it names, else the root). Every other log of the family
 * takes a family command only as an import, re-dated there. An admitted fact keeps its original
 * bytes, so its id is the author's id in every log that holds it, and a second delivery never makes
 * a second entry.
 */
describe('fork-family command imports (Layer 3)', () => {
  it('admit a fact in exactly the logs its target covers, with its original id, once', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const domains = [{ domain: 'app', isDefaultDomain: true, topics: ['app'] }]
    const copyOf = (parent: DomainLogGenesis) => ({
      parentLogId: parent.logId,
      ...(familyRootOf(parent) !== parent.logId ? { familyRootLogId: familyRootOf(parent) } : {}),
      parentThroughMs: 0,
      forkMode: 'clean-fork' as const,
    })
    // Two families: a root with two copies and a copy of a copy, and an unrelated log with one copy
    const root = await createLog(host, { creator: owner, domains })
    const a = await createLog(host, { creator: owner, domains, origin: copyOf(root) })
    const b = await createLog(host, { creator: owner, domains, origin: copyOf(root) })
    const aa = await createLog(host, { creator: owner, domains, origin: copyOf(a) })
    const other = await createLog(host, { creator: owner, domains })
    const otherCopy = await createLog(host, { creator: owner, domains, origin: copyOf(other) })
    const logs = [root, a, b, aa, other, otherCopy]
    expect(familyRootOf(aa)).toBe(root.logId)
    expect(familyRootOf(otherCopy)).toBe(other.logId)

    /** Where an entry was written: in `log`, for that log alone or for the family with this root. */
    interface Home { readonly log: string; readonly family: string | null }
    const covers = ({ log: home, family }: Home, log: DomainLogGenesis): boolean => home === log.logId && (family === null || family === familyRootOf(log))
    // An import of a family command enters every other log of its family
    const imports = ({ log: home, family }: Home, log: DomainLogGenesis): boolean => family === familyRootOf(log) && home !== log.logId

    // Facts are dated after every log of the test began (a fact dated before its log's genesis is refused)
    let t = Math.max(...logs.map(log => log.createdAtMs))
    await fc.assert(fc.asyncProperty(
      fc.boolean(),
      fc.nat({ max: logs.length - 1 }),
      fc.subarray(logs.map((_, i) => i), { minLength: 1 }),
      fc.boolean(),
      fc.nat({ max: logs.length - 1 }),
      async (shared, named, destinations, again, home) => {
        // A family that isn't the log's own counts nowhere
        const at: Home = { log: logs[named]!.logId, family: shared ? familyRootOf(logs[home]!) : null }
        t += 1
        const fact = written(owner, { logId: at.log, domain: 'app', at: t, commands: [{ topic: 'app', command: 'note', input: { t } }], family: at.family })
        const factId = fact.said.id
        for (const i of destinations) {
          const log = logs[i]!
          const [res] = await host.submitEntries(log.logId, { domain: 'app', items: [fact] })
          expect(res!.ok, `${JSON.stringify(at)} -> ${i}`).toBe(covers(at, log))
          if (shared) {
            const carried = written(owner, { logId: log.logId, domain: 'app', at: t, takes: fact })
            const [imported] = await host.submitEntries(log.logId, { domain: 'app', items: [carried] })
            expect(imported!.ok, `import of ${JSON.stringify(at)} -> ${i}`).toBe(imports(at, log))
          }
          if (!res!.ok) continue
          // Byte for byte what its author signed
          expect(res!.entry.id).toBe(factId)
          expect((await host.pullAfter(log.logId, 'app', '')).entries.find(e => e.id === factId)!.entry).toEqual(fact.entry)
          if (again) {
            const [second] = await host.submitEntries(log.logId, { domain: 'app', items: [fact] })
            // A retry returns the original receipt, not a fresh timestamp, and says nothing about the clock: when it came first is over
            expect(second).toEqual({ ok: true, entry: res!.entry })
          }
        }
      },
    ), { numRuns: 60 })
  }, 120_000)
})
