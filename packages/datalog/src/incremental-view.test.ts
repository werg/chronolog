import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { buildProllyTree } from '@chronolog/prolly'
import { evaluateProgram } from './reference.js'
import { IncrementalDatalogViews, type RelationDelta } from './incremental-view.js'
import { vString } from './values.js'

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
    const inc = await views.proveLookup('dentry', '/home/alice/a.txt')
    expect(inc.proof.kind).toBe('inclusion')
    expect(views.verifyLookupProof(inc.root, inc.proof)).toBe(true)

    const abs = await views.proveLookup('dentry', '/home/alice/missing.txt')
    expect(abs.proof.kind).toBe('absence')
    expect(views.verifyLookupProof(abs.root, abs.proof)).toBe(true)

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
