import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import {
  LogService,
  computeFactId,
  createLog,
  createLogIdentity,
  familyRootOf,
  signFact,
  type DomainLogGenesis,
  type FactTarget,
} from '@chronolog/peer-session'

/**
 * Layer 3: union merges across a fork family (REDESIGN §8.5). Whatever tree of copies and whatever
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
    const domains = [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['app'] }]
    const copyOf = (parent: DomainLogGenesis) => ({
      parentLogId: parent.logId,
      ...(familyRootOf(parent) !== parent.logId ? { familyRootLogId: familyRootOf(parent) } : {}),
      parentThroughMs: 0,
      bootstrapDerivationHash: '00'.repeat(32),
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

    const covers = (target: FactTarget, log: DomainLogGenesis): boolean =>
      target.kind === 'log' ? target.logId === log.logId
        : target.kind === 'lineage' ? target.logId === log.logId || target.logId === log.origin?.parentLogId
          : target.rootLogId === familyRootOf(log) && (target.logId ?? target.rootLogId) === log.logId
    // An import of a family command enters every other log of its family
    const imports = (target: FactTarget, log: DomainLogGenesis): boolean =>
      target.kind === 'family' && target.rootLogId === familyRootOf(log) && (target.logId ?? target.rootLogId) !== log.logId

    // Facts are dated after every log of the test began (a fact dated before its log's genesis is refused)
    let t = Math.max(...logs.map(log => log.createdAtMs))
    await fc.assert(fc.asyncProperty(
      fc.constantFrom('log', 'lineage', 'family'),
      fc.nat({ max: logs.length - 1 }),
      fc.subarray(logs.map((_, i) => i), { minLength: 1 }),
      fc.boolean(),
      fc.nat({ max: logs.length - 1 }),
      async (kind, named, destinations, again, home) => {
        const id = logs[named]!.logId
        // A family command names its home when that is a copy of its family (`familyTarget`)
        const homeId = logs[home]!.logId
        const target: FactTarget = kind !== 'family' ? { kind, logId: id }
          : homeId !== id && familyRootOf(logs[home]!) === id ? { kind, rootLogId: id, logId: homeId } : { kind, rootLogId: id }
        t += 1
        const fact = signFact({
          v: 1, author: owner.publicKey, authorTime: t, target, label: 'public',
          parts: [{ kind: 'command', topic: 'app', command: 'note', input: { t } }],
        }, owner.signingSeed)
        const factId = computeFactId(fact)
        for (const i of destinations) {
          const log = logs[i]!
          const [res] = await host.submitEntries(log.logId, { domain: 'app', items: [{ publicFact: fact }] })
          expect(res!.ok, `${kind} ${named} -> ${i}`).toBe(covers(target, log))
          if (kind === 'family') {
            const carried = signFact({ v: 1, author: owner.publicKey, authorTime: t, target: { kind: 'log', logId: log.logId }, label: 'public', parts: [{ kind: 'import', fact }] }, owner.signingSeed)
            const [imported] = await host.submitEntries(log.logId, { domain: 'app', items: [{ publicFact: carried }] })
            expect(imported!.ok, `import of ${kind} ${named} -> ${i}`).toBe(imports(target, log))
          }
          if (!res!.ok) continue
          // The entry is the author's fact, byte for byte
          expect(res!.entry.factId).toBe(factId)
          expect(computeFactId(res!.entry.publicFact!)).toBe(factId)
          if (again) {
            const [second] = await host.submitEntries(log.logId, { domain: 'app', items: [{ publicFact: fact }] })
            // A retry returns the original receipt, not a fresh timestamp.
            expect(second).toEqual(res)
          }
        }
      },
    ), { numRuns: 60 })
  }, 120_000)
})
