/**
 * Layer 3: one answer to "who may do what, and where" (docs/RIGHTS_IN_PROGRAMS.md). For random grants on a page and its topics, and cuts there (rules by which only what is given at the place counts), and as they come and go,
 * these answer alike, about anybody and at every place:
 *
 * - a reference written out here: grants reach down, a cut stops them, and only a grant that gives `govern` on the page passes it;
 * - the log's view (`LogAuthorityView.whoMay`), by single question, by somebody's words and by a word's holders;
 * - a program's `ctx.can` and SQL `chronolog_can()` as an entry is folded, in this process and in a worker, for the same fuel;
 * - the same program asked in a read.
 */
import { createLogIdentity } from '@chronolog/peer-session'
import * as fc from 'fast-check'
import { describe, expect, it, onTestFinished } from 'vitest'
import { admitAs } from '../../peer-session/src/authority-asked.js'
import type { AuthorityAssertion } from '../../peer-session/src/authority-statements.js'
import { onlyHere, ruleStatement } from '../../peer-session/src/log-session-rules.js'
import { rightsFold } from '../../peer-session/src/rights-fold.fixture.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

/** Answers each `{ word, who, at }` twice: from the VM and from SQL. */
const ASKS = `import { openDb } from 'chronolog:sqlite'
const answers = (asks, ctx) => {
  const db = openDb(null)
  try {
    return asks.map(({ word, who, at }) => [
      ctx.can(word, at === undefined ? { who } : { who, at }),
      db.query('SELECT chronolog_can(?, ?, ?)', [word, who, at ?? null]).rows[0][0] === 1,
    ])
  } finally { db.close() }
}
export default {
  reduce(state, tx, ctx) { return { ok: true, state: { said: answers(tx.payload, ctx) } } },
  query(state, asks, ctx) { return answers(asks, ctx) },
}`

const TOPICS = ['crm', 'crm/eu', 'notes'] as const
const SALES = 'crm.sales'
/** What the roles give (docs/AUTHORITY_MODEL.md §2.4), with the word that this log declares. */
const ROLES: Readonly<Record<string, readonly string[]>> = {
  owner: ['read', 'write', 'introduce', 'admit', 'courier', 'bind', 'govern', 'seal', 'anchor', 'decide', 'moderate', SALES],
  admin: ['read', 'write', 'introduce', 'admit', 'courier', 'bind', 'anchor', 'decide', SALES],
  courier: ['read', 'courier'],
  writer: ['read', 'write', 'introduce', 'decide'],
  reader: ['read'],
}
/** The place itself and all above it, from the nearest to the page. */
const wayUp = (at: string): readonly string[] => at === 'topic:crm/eu' ? [at, 'topic:crm', 'page'] : at === 'page' ? [at] : [at, 'page']
/** The ways a program may write a place, with what each means to one that runs in `here`. */
const PLACES: readonly (readonly [string | undefined, (here: string) => string])[] = [
  [undefined, here => `topic:${here}`], ['/', () => 'page'], ['crm', () => 'topic:crm'], ['topic:crm', () => 'topic:crm'], ['crm/eu', () => 'topic:crm/eu'], ['notes', () => 'topic:notes'], ['branch:main', () => 'branch:main'],
]

interface Grant { readonly who: number; readonly role: string; readonly target: string }
type Step = { readonly kind: 'grant'; readonly grant: Grant } | { readonly kind: 'cut'; readonly topic: string }
const PEOPLE = 3
const person = fc.nat(PEOPLE - 1)
// On a topic only what gives more than `read`: a public topic is read by all who read the page
const arbStep: fc.Arbitrary<Step> = fc.oneof(
  { weight: 2, arbitrary: fc.record({ who: person, role: fc.constantFrom('admin', 'writer'), target: fc.constantFrom(...TOPICS.map(t => `topic:${t}`)) }).map(grant => ({ kind: 'grant' as const, grant })) },
  { weight: 2, arbitrary: fc.record({ who: person, role: fc.constantFrom('admin', 'courier', 'writer'), target: fc.constant('page') }).map(grant => ({ kind: 'grant' as const, grant })) },
  { weight: 2, arbitrary: fc.constantFrom(...TOPICS).map(topic => ({ kind: 'cut' as const, topic })) },
)
const arbAsk = fc.record({
  word: fc.constantFrom(...ROLES['owner']!, 'do:retire'),
  // Everybody, the owner and somebody who never came in
  who: fc.nat(PEOPLE + 1),
  place: fc.nat(PLACES.length - 1),
})

describe('a right at a place', () => {
  it('is the same for the reference, the view, ctx.can and chronolog_can, in this process and in a worker', async () => {
    const host = createSourceReducerHost({ maxWorkers: 1 })
    onTestFinished(() => host.close())
    // A sandbox starts the worker. Before it is ready nothing is called: it would load that first, and calls would run here meanwhile
    host.sandbox({})
    await expect.poll(() => host.workersReady, { timeout: 60_000 }).toBe(true)
    const seen = { yes: 0, no: 0, stopped: 0 }
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ step: arbStep, here: fc.constantFrom(...TOPICS), asks: fc.array(arbAsk, { minLength: 6, maxLength: 14 }) }), { minLength: 5, maxLength: 9 }),
      async rounds => {
        const log = await rightsFold({ source: ASKS, topics: TOPICS }), { owner, say, view } = log
        const people = Array.from({ length: PEOPLE }, () => createLogIdentity()), stranger = createLogIdentity(), all = [...people, owner, stranger].map(({ id }) => id)
        say(owner, [{ relation: 'capability', name: SALES, label: 'Sales', defaultRoles: ['owner', 'admin'] }])
        say(owner, people.flatMap(({ publicKeyHex }) => admitAs(publicKeyHex, 'reader')))

        const grants = new Map<string, Grant>(), cuts = new Set<string>()
        /** By the reference; `cutsToo` false: as if nothing were cut. */
        const holds = (who: number, word: string, at: string, cutsToo = true): boolean => {
          if (who === PEOPLE + 1) return false
          const way = wayUp(at), asked = word.startsWith('do:') ? 'write' : word
          const own: readonly Grant[] = who === PEOPLE ? [{ who, role: 'owner', target: 'page' }] : [{ who, role: 'reader', target: 'page' }, ...[...grants.values()].filter(g => g.who === who)]
          return own.some(({ role, target }) => {
            const above = way.indexOf(target)
            if (above < 0 || !ROLES[role]!.includes(asked)) return false
            return !cutsToo || asked === 'read' || role === 'owner' || !way.slice(0, above).some(place => cuts.has(place))
          })
        }

        const here = log.device(), there = log.device(host.sandbox({ sqliteDriver: log.sqliteDriver }))
        for (const { step, here: topic, asks } of rounds) {
          // What is there goes again, so rights end as well as begin
          const change: AuthorityAssertion = (() => {
            if (step.kind === 'cut') {
              const target = `topic:${step.topic}`, lifted = cuts.delete(target)
              if (lifted) return { relation: 'end', id: view.latest().registers.ruleAt.get(step.topic)![0]! }
              cuts.add(target)
              // All but `read`: these topics are public
              return ruleStatement(onlyHere(step.topic, ROLES['owner']!.filter(word => word !== 'read')))
            }
            const { who, role, target } = step.grant, key = JSON.stringify(step.grant), gone = grants.delete(key)
            if (!gone) grants.set(key, step.grant)
            return { relation: gone ? 'revoke_grant' : 'grant', subject: `pid:${people[who]!.id}`, role, target }
          })()
          say(owner, [change])

          const given = asks.map(({ word, who, place }) => ({ word, who: all[who]!, ...(PLACES[place]![0] === undefined ? {} : { at: PLACES[place]![0] }) }))
          const places = asks.map(({ place }) => PLACES[place]![1](topic)), expected = asks.map(({ word, who }, i) => holds(who, word, places[i]!))
          for (const [i, { word, who }] of asks.entries()) {
            seen[expected[i]! ? 'yes' : 'no']++
            if (!expected[i]! && holds(who, word, places[i]!, false)) seen.stopped++
          }

          const entry = log.write(owner, topic, 'ask', given), [one, other] = [await here.fold(entry, 1_000_000), await there.fold(entry, 1_000_000)]
          expect(one).toMatchObject({ status: 'accepted' })
          expect(other).toEqual(one)
          const twice = expected.map(held => [held, held])
          expect((here.engine.getTopicState(topic) as { said: unknown }).said).toEqual(twice)
          expect(there.engine.getTopicState(topic)).toEqual(here.engine.getTopicState(topic))
          expect(await here.ask(topic, given)).toEqual(twice)

          const rights = view.whoMay(log.now())
          for (const [i, { word, who }] of asks.entries()) {
            const at = places[i]!
            expect(rights.can(all[who]!, word, at), `${word} at ${at}`).toBe(expected[i])
            expect(rights.holders(word, at), `${word} at ${at}`).toEqual(all.filter((_, n) => holds(n, word, at)).sort())
            expect([...rights.words(all[who]!, at)].sort(), at).toEqual(ROLES['owner']!.filter(w => holds(who, w, at)).sort())
          }
        }
      },
    ), { numRuns: 12 })
    expect(host.poolStats().inProcessCalls).toBe(0)
    // Not all of one kind, and some of them because of a cut
    expect(Math.min(seen.yes, seen.no, seen.stopped)).toBeGreaterThan(0)
  }, 300_000)
})
