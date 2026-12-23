import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { buildProllyTree, proveProllyLookup, verifyProllyProof } from '@chronolog/prolly'
import { DatalogParseError, MAX_PARSE_DEPTH, parseProgram } from './parser.js'
import { evaluateProgram, FuelExhaustedError } from './reference.js'
import { DatalogEnginePoisonedError, IncrementalDatalogViews, type RelationDelta } from './incremental-view.js'
import { vFloat, vInt, vString } from './values.js'

const VFS_AND_AUTH_PROGRAM = `
relation grant(Issuer, Subject, Cap, Resource) base;
relation revoke(Issuer, Subject, Cap, Resource) base;
relation dentry(Path, Ino, ContentHash) base proof_key(order-keyed: Path);

relation active_grant(Issuer, Subject, Cap, Resource) derived;
relation delegate_edge(Issuer, Subject, Resource) derived;
relation can(Principal, Cap, Resource) derived proof_key(hash-keyed: Principal, Cap, Resource);

active_grant(I, S, C, R) :-
  grant(I, S, C, R),
  not revoke(I, S, C, R).

delegate_edge(I, S, R) :-
  active_grant(I, S, "delegate", R).

can(S, C, R) :-
  active_grant(_I, S, C, R),
  C != "delegate".

can(S2, C, R) :-
  can(S1, C, R),
  delegate_edge(S1, S2, R).
`

describe('Phase 4: IncrementalDatalogViews + Prolly integration', () => {
  it('forbids direct writes to derived relations, matches reference.ts across recursive revocation, and rolls back via savepoint()', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const views = new IncrementalDatalogViews(VFS_AND_AUTH_PROGRAM, { cas })
    const deltas: RelationDelta[] = []
    views.subscribe('can', d => deltas.push(d))

    // Clients MUST NOT assert directly into derived `can` relation!
    await expect(
      views.applyDelta({
        inserts: { can: [[vString('mallory'), vString('admin'), vString('*')]] },
      }),
    ).rejects.toThrow('DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:can')

    // Build transitive delegation chain: root -> alice (write /work) -> bob -> carol
    await views.applyDelta({
      inserts: {
        grant: [
          [vString('root'), vString('alice'), vString('write'), vString('/work')],
          [vString('alice'), vString('bob'), vString('delegate'), vString('/work')],
          [vString('bob'), vString('carol'), vString('delegate'), vString('/work')],
        ],
      },
    })

    expect(views.query('can')).toHaveLength(3)
    const rootBeforeRevoke = views.rootOf('can')!
    const sp = views.savepoint()

    // Revoke alice -> bob delegation: MUST retract BOTH bob AND carol transitively!
    await views.applyDelta({
      inserts: {
        revoke: [[vString('alice'), vString('bob'), vString('delegate'), vString('/work')]],
      },
    })

    const refRes = evaluateProgram(VFS_AND_AUTH_PROGRAM, {
      facts: {
        grant: [
          [vString('root'), vString('alice'), vString('write'), vString('/work')],
          [vString('alice'), vString('bob'), vString('delegate'), vString('/work')],
          [vString('bob'), vString('carol'), vString('delegate'), vString('/work')],
        ],
        revoke: [[vString('alice'), vString('bob'), vString('delegate'), vString('/work')]],
      },
    })
    expect(views.query('can')).toEqual(refRes.query('can'))
    expect(views.query('can')).toHaveLength(1)
    expect(deltas.at(-1)?.removed).toHaveLength(2)

    // Rollback to savepoint restores exact derived tuples AND exact Prolly root!
    views.rollback(sp)
    expect(views.query('can')).toHaveLength(3)
    expect(views.rootOf('can')).toBe(rootBeforeRevoke)

    // Diamond rederivation (DRed): add alternative path root -> dave -> carol, revoke alice -> bob -> carol survives!
    await views.applyDelta({
      inserts: {
        grant: [
          [vString('root'), vString('dave'), vString('write'), vString('/work')],
          [vString('dave'), vString('carol'), vString('delegate'), vString('/work')],
        ],
      },
    })
    await views.applyDelta({
      inserts: {
        revoke: [[vString('alice'), vString('bob'), vString('delegate'), vString('/work')]],
      },
    })
    expect(views.verifyAgainstOracle()).toEqual({ ok: true, mismatches: [] })
    expect(views.stats.incrementalStrata).toBeGreaterThan(0)
    expect(views.stats.fullFallbackStrata).toBe(0)

    // Unrelated dentry mutation skips ALL auth strata completely!
    const skippedBefore = views.stats.skippedStrata
    await views.applyDelta({
      inserts: { dentry: [[vString('/tmp/x'), vString('ino-99'), vString('h99')]] },
    })
    expect(views.stats.skippedStrata).toBeGreaterThan(skippedBefore)
    expect(views.verifyAgainstOracle()).toEqual({ ok: true, mismatches: [] })
  })

  it('maintains order-keyed Prolly trees incrementally for VFS prefix scans and pure-JS inclusion/absence proofs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const views = new IncrementalDatalogViews(VFS_AND_AUTH_PROGRAM, { cas })

    await views.applyDelta({
      inserts: {
        dentry: [
          [vString('/etc/hosts'), vString('ino-1'), vString('h1')],
          [vString('/home/alice/a.txt'), vString('ino-2'), vString('h2')],
          [vString('/home/alice/b.txt'), vString('ino-3'), vString('h3')],
          [vString('/home/bob/c.txt'), vString('ino-4'), vString('h4')],
        ],
      },
    })

    // Prefix scan for `/home/alice/` returns ONLY Alice's entries in sorted order
    const aliceEntries = await views.scanRange('dentry', { prefix: '/home/alice/' })
    expect(aliceEntries.map(e => new TextDecoder().decode(e.key))).toEqual([
      '/home/alice/a.txt',
      '/home/alice/b.txt',
    ])

    // Pure-JS inclusion & absence proofs verify against the incremental Prolly root
    const root = views.rootOf('dentry')!, inc = await proveProllyLookup(cas, root, utf8('/home/alice/a.txt'))
    expect(inc.kind).toBe('inclusion')
    expect(verifyProllyProof(root, inc).valid).toBe(true)

    const abs = await proveProllyLookup(cas, root, utf8('/home/alice/missing.txt'))
    expect(abs.kind).toBe('absence')
    expect(verifyProllyProof(root, abs).valid).toBe(true)

    // Incremental mutateProllyTree root matches a fresh buildProllyTree bit-for-bit!
    await views.applyDelta({
      retractions: { dentry: [[vString('/home/alice/b.txt'), vString('ino-3'), vString('h3')]] },
      inserts: { dentry: [[vString('/home/alice/d.txt'), vString('ino-5'), vString('h5')]] },
    })
    const remaining = await views.scanRange('dentry', {})
    const rebuiltRoot = await buildProllyTree(
      cas,
      remaining.map(r => ({ key: r.key, value: r.value })),
      { keyMode: 'order-keyed', domain: 'chronolog/prolly/rel/dentry/v1', partition: 'public' },
    )
    expect(views.rootOf('dentry')).toBe(rebuiltRoot)
  })
})

describe('IncrementalDatalogViews regressions (reference semantics, atomic applies)', () => {
  it('re-evaluates strata whose changed input is read only inside an aggregate body', () => {
    const views = new IncrementalDatalogViews(
      `relation prop(P) base; relation vote(P, V) base; relation passed(P) derived;
       passed(P) :- prop(P), count(V : vote(P, V)) >= 2.`,
      {},
    )
    expect(views.syncBaseFactsSync({ prop: [[vString('p1')]], vote: [[vString('p1'), vString('alice')]] }).query('passed')).toEqual([])
    const res = views.syncBaseFactsSync({
      prop: [[vString('p1')]],
      vote: [[vString('p1'), vString('alice')], [vString('p1'), vString('bob')]],
    })
    expect(res.query('passed')).toEqual([[vString('p1')]])
    expect(views.verifyAgainstOracle().ok).toBe(true)
  })

  it('uses the reference literal semantics: typed comparisons, named _Y variables, == binding', () => {
    const src = `relation v(X) base; relation e(A, B) base; relation f(A) base;
      relation gt(X) derived; relation via(X) derived; relation same(X, Y) derived;
      gt(X) :- v(X), X > 5.
      via(X) :- e(_Y, X), f(_Y).
      same(X, Y) :- v(X), Y == X.`
    const facts = {
      v: [[vString('a')], [vInt(3)], [vInt(9)], [vFloat(NaN)], [vFloat(7.5)]],
      e: [[vString('k1'), vString('x1')], [vString('k2'), vString('x2')]],
      f: [[vString('k1')]],
    }
    const ref = evaluateProgram(src, { facts })
    const views = new IncrementalDatalogViews(src, {})
    views.syncBaseFactsSync({ v: [], e: [], f: [] })
    const inc = views.syncBaseFactsSync(facts) // maintained incrementally (DRed), not from scratch
    for (const rel of ['gt', 'via', 'same']) expect(inc.query(rel)).toEqual(ref.query(rel))
    expect(inc.query('gt')).toEqual([[vInt(9)]])
    expect(inc.query('via')).toEqual([[vString('x1')]])
    expect(views.stats.incrementalStrata).toBeGreaterThan(0)
  })

  it('evaluates checks on every apply instead of dropping them', () => {
    const views = new IncrementalDatalogViews(`relation v(X) base; relation p(X) derived; p(X) :- v(X). check if p("must").`, {})
    expect(views.syncBaseFactsSync({ v: [[vString('x')]] }).allChecksPassed).toBe(false)
    expect(views.syncBaseFactsSync({ v: [[vString('must')]] }).allChecksPassed).toBe(true)
  })

  it('rolls an exhausted apply back completely and stays usable', () => {
    const src = `relation e(A, B) base; relation tc(A, B) derived; tc(A, B) :- e(A, B). tc(A, C) :- tc(A, B), e(B, C).`
    const views = new IncrementalDatalogViews(src, {})
    const chain = (n: number) => Array.from({ length: n }, (_, i) => [vInt(i), vInt(i + 1)])
    const before = views.syncBaseFactsSync({ e: chain(5) })
    expect(() => views.syncBaseFactsSync({ e: chain(30) }, { maxFuel: 50 })).toThrow(FuelExhaustedError)
    const after = views.toReferenceResult()
    expect(after.query('tc')).toEqual(before.query('tc'))
    expect(after.query('e')).toEqual(before.query('e'))
    expect(views.syncBaseFactsSync({ e: chain(30) }, {}).query('tc')).toEqual(evaluateProgram(src, { facts: { e: chain(30) } }).query('tc'))
  })

  it('poisons the engine when the async Prolly commit fails', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const views = new IncrementalDatalogViews(VFS_AND_AUTH_PROGRAM, { cas })
    await views.applyDelta({ inserts: { dentry: [[vString('/a'), vString('i1'), vString('h1')]] } })
    const original = cas.put.bind(cas)
    ;(cas as { put: unknown }).put = () => Promise.reject(new Error('disk full'))
    await expect(views.applyDelta({ inserts: { dentry: [[vString('/b'), vString('i2'), vString('h2')]] } })).rejects.toThrow('disk full')
    ;(cas as { put: unknown }).put = original
    expect(views.poisoned).toBe(true)
    expect(() => views.toReferenceResult()).toThrow(DatalogEnginePoisonedError)
    await expect(views.applyDelta({ inserts: {} })).rejects.toThrow(DatalogEnginePoisonedError)
  })

  it('caps parser nesting at MAX_PARSE_DEPTH on every platform', () => {
    const nested = (n: number) => `relation v(X) base; relation p(Y) derived; p(Y) :- v(X), Y = ${'('.repeat(n)}X${')'.repeat(n)}.`
    expect(() => parseProgram(nested(MAX_PARSE_DEPTH - 10))).not.toThrow()
    expect(() => parseProgram(nested(5000))).toThrow(DatalogParseError)
    expect(() => parseProgram(`relation v(X) base; relation p(Y) derived; p(Y) :- v(X), Y = X${' + 1'.repeat(100_000)}.`)).toThrow(DatalogParseError)
  })
})
