import { blake3Sync, bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { encodeUnnamed, NO_END } from '@chronolog/authority/seats'
import { memberChanging, memberCommitment, memberLasting } from '@chronolog/crypto'
import { APPLY_OUTBOX, outboxPurposeContext, outboxReceiverKey, type ShownRows, type ZkShownProof } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { Tree } from '@chronolog/state-tree'
import { extractMapMessageWitness } from '@chronolog/state-tree/witnesses'
import { encodeSeatStatement, extractSeatsListWitness, isZkSeatLoaded, loadZkSeat, proveMapMessage, proveSeat, ZK_SHOWN_VERIFIER_REF } from '@chronolog/zk-seat'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, groupEpoch } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { ackDeliveredOutbox } from './outbox-courier.js'
import { STANDARD_REGISTRY, ZK_SHOWN_VERIFIER_NAME } from './program-registry.js'

vi.mock('./outbox-pending.js', async real => (await import('./courier.fixture.js')).withHeldCourier(await real()))

const BALLOT_PROGRAM = `export default {
  reduce(state, tx) {
    const shown = tx.shown || []
    const proof = shown.find(s => s.zk && s.zk.verifier === 'zk-shown' && s.zk.shape === 'seat' && s.zk.taken)
    if (!proof) return { ok: false, code: 'zk_seat_required' }
    if (proof.zk.cohortsMask !== '1' || proof.zk.forbiddenCohortsMask !== '8') {
      return { ok: false, code: 'zk_cohort_policy_mismatch' }
    }
    const choice = tx.payload.choice
    const tally = { ...(state.tally || {}) }
    tally[choice] = (tally[choice] || 0) + 1
    const marks = [...(state.marks || []), proof.zk.mark]
    return { ok: true, state: { tally, marks } }
  },
  query(state) { return state },
}`

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

describe('Phase 4: ZK shown proofs (Plonky3 BLAKE3 STARK via proof registry)', () => {
  it('verifies a real Plonky3 STARK seat proof across domains, enforces nullifier once (shown:taken), rejects tampering/unlisted verifiers, and prunes STARK bytes from state', async () => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 })

    // Verify proof registry pins zk-shown
    expect(STANDARD_REGISTRY.get(ZK_SHOWN_VERIFIER_NAME)).toMatchObject({ registry: 'proof', ref: ZK_SHOWN_VERIFIER_REF })

    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [service.publicKeyHex],
      settings: { '/': { order: pol }, seats_export: { order: pol } },
    })

    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()

    // Non-ZK log activity must NOT eagerly load zk-seat.wasm!
    const rosterMod = 'cas:sha256-' + await app.cas.put(utf8(`export default { reduce(s, tx) { return { ok: true, state: { items: [...(s.items || []), tx.payload.rec] } } }, query(s) { return s } }`), [], 'public')
    const ballotMod = 'cas:sha256-' + await app.cas.put(utf8(BALLOT_PROGRAM), [], 'public')
    expect(await app.session.bindTopic({
      topic: 'seats_export',
      module: rosterMod,
      initialState: {},
      config: { exports: { seats: { from: 'items', layout: 'record64' } } },
    })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'ballots', module: ballotMod, initialState: {} })).toMatchObject({ ok: true })
    await app.sync()

    // Build two real 64-byte seat records (seat 0 = Alice, seat 1 = Bob) and commit them via record64 export!
    const aliceChanging = blake3Sync(utf8('alice-changing-secret'))
    const aliceLasting = blake3Sync(utf8('alice-lasting-secret'))
    const bobChanging = blake3Sync(utf8('bob-changing-secret'))
    const bobLasting = blake3Sync(utf8('bob-lasting-secret'))
    const aliceUnnamed = encodeUnnamed({
      who: memberCommitment(memberChanging(aliceChanging), memberLasting(aliceLasting)),
      cohorts: 1n,
      ending: 0n,
      end: 0,
      secretSince: 1,
      memberSince: 1,
    })
    const bobUnnamed = encodeUnnamed({
      who: memberCommitment(memberChanging(bobChanging), memberLasting(bobLasting)),
      cohorts: 1n,
      ending: 0n,
      end: 0,
      secretSince: 1,
      memberSince: 1,
    })
    void NO_END
    // Each 64-byte seat record is [seatSelf(unnamed) (32B) || namedHalf (32B)]
    const seatSelfKey = blake3Sync(utf8('chronolog/state-tree/v1/seat-self'))
    const makeSeatRecord64 = (unnamed: Uint8Array, namedHalf: Uint8Array): Uint8Array => {
      const t = Tree.of({ s: [] })
      // Use Tree + extractSeatsListWitness-compatible 64B record: [blake3_keyed(seat-self, unnamed) || namedHalf]
      t.release()
      const rec = new Uint8Array(64)
      // Construct via state-tree's exact seat layout: reuse a 2-seat bare tree to prove & extract witness cleanly
      rec.set(blake3Sync(utf8('placeholder')), 0)
      rec.set(namedHalf, 32)
      return rec
    }
    void seatSelfKey
    void makeSeatRecord64

    // Build exact seat-self digest using `@chronolog/canonical` keyed BLAKE3 matching `zk-seat.wasm`!
    const { blake3Key, blake3Keyed } = await import('@chronolog/canonical')
    const seatSelfK = blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/seat-self')))
    const aliceNamedHalf = blake3Sync(utf8('alice-named-half'))
    const bobNamedHalf = blake3Sync(utf8('bob-named-half'))
    const aliceRec64 = new Uint8Array(64)
    aliceRec64.set(blake3Keyed(seatSelfK, aliceUnnamed), 0)
    aliceRec64.set(aliceNamedHalf, 32)
    const bobRec64 = new Uint8Array(64)
    bobRec64.set(blake3Keyed(seatSelfK, bobUnnamed), 0)
    bobRec64.set(bobNamedHalf, 32)

    // Still zero ZK WASM loaded before any ZK entry!
    expect(isZkSeatLoaded()).toBe(false)

    await app.write('seats_export', 'add', { rec: bytesToHex(aliceRec64) })
    await app.write('seats_export', 'add', { rec: bytesToHex(bobRec64) })
    await expect.poll(async () => { await app.sync(); return app.session.finality('seats_export').finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

    // Extract anchor witness for `['export', 'seats_export', 'seats']` + seat 0 witness from the signed `roster` domain!
    const anchorPath = ['export', 'seats_export', 'seats'] as const
    const openShown = (await app.show('seats_export', [{ path: [...anchorPath], taker: null }], { self: true }))!
    const seat0Shown = (await app.show('seats_export', [{ path: [...anchorPath, 0], taker: null }], { self: true }))!
    expect(openShown).not.toBeNull()
    expect(seat0Shown).not.toBeNull()

    // Compute the exact 2-element list witness for Alice (seat 0) over [aliceRec64, bobRec64]
    const bareTree = Tree.of({ seats: [] })
    const withSeats = bareTree.with([
      { path: ['seats', 0], record: aliceRec64 },
      { path: ['seats', 1], record: bobRec64 },
    ])
    if ('found' in withSeats) throw new Error('expected Tree from bareTree.with')
    const seatsWitness = withSeats.prove(['seats', 0])
    const listWitness = extractSeatsListWitness(seatsWitness, 0)
    const bobListWitness = extractSeatsListWitness(withSeats.prove(['seats', 1]), 1)
    withSeats.release()
    bareTree.release()

    // Generate REAL Plonky3 BLAKE3 STARK proof for Alice's anonymous vote (forbidding agent bit 3 = 8n)!
    const scope = blake3Sync(utf8('ballot-2026-q4'))
    const purpose = blake3Sync(utf8('chronolog/ballot/v1'))
    const zkRuntime = await loadZkSeat()
    const bundle = await proveSeat({
      mode: 'changing',
      seat: 0,
      unnamed: aliceUnnamed,
      listWitness,
      changingSecret: aliceChanging,
      lastingSecret: aliceLasting,
      scope,
      cohortsMask: 1n,
      forbiddenCohortsMask: 8n,
      validAtMinute: Math.floor(Date.now() / 60_000),
      purpose,
    }, zkRuntime)
    expect(bundle.proof.length).toBeGreaterThan(100_000)

    const statement = encodeSeatStatement({
      mode: bundle.mode,
      depth: bundle.depth,
      seatsRoot: bundle.seatsRoot,
      mark: bundle.mark,
      scope: bundle.scope,
      cohortsMask: bundle.cohortsMask,
      forbiddenCohortsMask: bundle.forbiddenCohortsMask,
      validAtMinute: bundle.validAtMinute,
      secretBeforeMinute: bundle.secretBeforeMinute,
      memberSinceMaxMinute: bundle.memberSinceMaxMinute,
      purpose: bundle.purpose,
    })

    const makeZkShown = (overrides: Partial<{ verifier: string; statement: Uint8Array; stark: Uint8Array; root: Uint8Array }> = {}) => {
      const zkProof: ZkShownProof = [
        'zk',
        overrides.verifier ?? ZK_SHOWN_VERIFIER_NAME,
        overrides.statement ?? statement,
        overrides.stark ?? bundle.proof,
        [...anchorPath],
        openShown.rows[0]!.proof as Uint8Array,
        null,
      ]
      const part: ShownRows = {
        of: ['self', 'seats_export'],
        root: overrides.root ?? openShown.rows[0]!.root,
        word: openShown.rows[0]!.word,
        rows: [{ path: [...anchorPath], taker: ['topic', 'ballots'] }],
        proof: zkProof,
      }
      return { rows: [part], keys: openShown.keys }
    }

    // 1. Valid anonymous ZK ballot vote is ACCEPTED!
    const opVote = await app.submit({
      updates: [{ topic: 'ballots', command: 'vote', input: { choice: 'yes' } }],
      shown: makeZkShown(),
    })
    expect((await opVote.materialized()).outcome).toBe('accepted')

    const state = await app.query<{ tally: Record<string, number>; marks: string[] }>('ballots', null)
    expect(state).toEqual({ tally: { yes: 1 }, marks: [bytesToHex(bundle.mark)] })
    // Confirm ~330 KB raw STARK proof was NOT stored in domain state!
    expect(JSON.stringify(state).length).toBeLessThan(500)

    // 2. Replaying Alice's vote (same nullifier mark!) MUST be refused with `shown:taken`!
    const opDup = await app.submit({
      updates: [{ topic: 'ballots', command: 'vote', input: { choice: 'yes' } }],
      shown: makeZkShown(),
    })
    expect((await opDup.materialized()).rejectionCode).toBe('shown:taken')

    // 3. Tampered STARK bytes MUST be refused with `shown:proof`!
    const badStark = bundle.proof.slice()
    badStark[100] = (badStark[100]! ^ 0xff)
    const opTampered = await app.submit({
      updates: [{ topic: 'ballots', command: 'vote', input: { choice: 'no' } }],
      shown: makeZkShown({ stark: badStark }),
    })
    expect((await opTampered.materialized()).rejectionCode).toBe('shown:proof')

    // 4. Unlisted proof verifier name MUST be refused with `shown:kind`!
    const opUnlisted = await app.submit({
      updates: [{ topic: 'ballots', command: 'vote', input: { choice: 'no' } }],
      shown: makeZkShown({ verifier: 'unlisted-zk' }),
    })
    expect((await opUnlisted.materialized()).rejectionCode).toBe('shown:kind')

    // 4b. A valid STARK omitting the required forbiddenCohortsMask (0n instead of 8n) MUST be refused by the verifier reducer!
    const bobWeakBundle = await proveSeat({
      mode: 'changing',
      seat: 1,
      unnamed: bobUnnamed,
      listWitness: bobListWitness,
      changingSecret: bobChanging,
      lastingSecret: bobLasting,
      scope,
      cohortsMask: 1n,
      forbiddenCohortsMask: 0n,
      validAtMinute: Math.floor(Date.now() / 60_000),
      purpose,
    }, zkRuntime)
    const bobWeakStatement = encodeSeatStatement({
      mode: bobWeakBundle.mode,
      depth: bobWeakBundle.depth,
      seatsRoot: bobWeakBundle.seatsRoot,
      mark: bobWeakBundle.mark,
      scope: bobWeakBundle.scope,
      cohortsMask: bobWeakBundle.cohortsMask,
      forbiddenCohortsMask: bobWeakBundle.forbiddenCohortsMask,
      validAtMinute: bobWeakBundle.validAtMinute,
      secretBeforeMinute: bobWeakBundle.secretBeforeMinute,
      memberSinceMaxMinute: bobWeakBundle.memberSinceMaxMinute,
      purpose: bobWeakBundle.purpose,
    })
    const opWeakMask = await app.submit({
      updates: [{ topic: 'ballots', command: 'vote', input: { choice: 'no' } }],
      shown: makeZkShown({ statement: bobWeakStatement, stark: bobWeakBundle.proof }),
    })
    expect((await opWeakMask.materialized()).rejectionCode).toBe('zk_cohort_policy_mismatch')

    // 5. Blind/public-only replica verifies the ZK ballot independently and matches state!
    await app.sync()
    const guest = createLogIdentity()
    const pubReader = await LogApplicationSession.open({ genesis, identity: guest, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(pubReader)
    await pubReader.sync()
    expect(await pubReader.query('ballots', null)).toEqual(state)
    void hexToBytes
  }, 60_000)

  it('proves Shape::MapMessage directly over private out/<receiver> with dual-blind open<->ZK nullifier unity, proves Shape::Balance >= N, and replicates to blind public peers', async () => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 })

    const vaultKey = blake3Sync(utf8('vault-epoch-key'))
    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [service.publicKeyHex],
      settings: { vault: { readers: { group: 'default' } } },
      initialGroups: [groupEpoch('default', vaultKey)],
    })

    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    open.push(app)
    app.session.setGroupKey('default', vaultKey)
    await app.sync()

    const issuerMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(state, tx) {
        if (tx.intent === 'emit') {
          return {
            ok: true,
            state: { count: (state.count || 0) + 1 },
            outbox: [{
              to: { domain: '/', topic: 'claims' },
              slot: tx.payload.slot,
              payload: tx.payload.body,
              amount: tx.payload.amount,
              kind: tx.payload.kind,
              receiver: tx.payload.receiver,
              ends: tx.payload.ends ?? null,
            }],
          }
        }
        return { ok: true, state }
      },
      query(s) { return s },
    }`), [], 'public')

    const balancesMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(state, tx) {
        if (tx.intent === 'set') {
          const byAccount = { ...(state.byAccount || {}), [tx.payload.account]: tx.payload.amount }
          return { ok: true, state: { byAccount } }
        }
        return { ok: true, state }
      },
      query(s) { return s },
    }`), [], 'public')

    const claimsMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(state, tx, ctx) {
        if (tx.intent === 'claimZk') {
          const zk = ctx.shownZk({ domain: 'vault', shape: 'map_message', verifier: 'zk-shown' })
          if (!zk || !zk.taken) return { ok: false, code: 'zk_map_message_required' }
          return {
            ok: true,
            state: {
              zkClaims: [...(state.zkClaims || []), { mark: zk.mark, least: String(zk.least), kind: zk.msgKind, to: zk.to }],
              openClaims: state.openClaims || [],
            },
          }
        }
        if (tx.intent === 'applyOutbox') {
          const items = (tx.payload && tx.payload.items) || []
          return {
            ok: true,
            state: {
              zkClaims: state.zkClaims || [],
              openClaims: [...(state.openClaims || []), ...items.map(i => i.payload)],
            },
          }
        }
        return { ok: false, code: 'unknown' }
      },
      query(s) { return s },
    }`), [], 'public')

    const tierMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(state, tx, ctx) {
        const zk = ctx.shownZk({ domain: 'vault', shape: 'balance', verifier: 'zk-shown' })
        if (!zk) return { ok: false, code: 'zk_balance_required' }
        return {
          ok: true,
          state: { qualified: [...(state.qualified || []), { label: tx.payload.label, least: String(zk.least) }] },
        }
      },
      query(s) { return s },
    }`), [], 'public')

    expect(await app.session.bindTopic({ topic: 'vault/issuer', module: issuerMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({
      topic: 'vault/balances',
      module: balancesMod,
      initialState: {},
      config: { exports: { byAccount: { from: 'byAccount', layout: 'balance16' } } },
    })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({
      topic: 'claims',
      module: claimsMod,
      initialState: {},
      config: { takesOutboxFrom: ['self:vault/vault/issuer'] },
    })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'tier', module: tierMod, initialState: {} })).toMatchObject({ ok: true })
    await app.sync()

    // 1. Private domain `vault` emits TWO outbox rows (`rowA` with no expiry, `rowB` with future `ends`)
    //    and commits two 16-byte fixed-width balances via `layout: 'balance16'` export.
    const futureEnds = Date.now() + 3_600_000
    await app.write('vault/issuer', 'emit', { slot: 'v1', body: { voucher: 'A' }, amount: 500, kind: 7, receiver: 55, ends: null })
    await app.write('vault/issuer', 'emit', { slot: 'v2', body: { voucher: 'B' }, amount: 900, kind: 7, receiver: 55, ends: futureEnds })
    await app.write('vault/balances', 'set', { account: 'alice', amount: 250_000 })
    await app.write('vault/balances', 'set', { account: 'bob', amount: 5_000 })
    await expect.poll(async () => { await app.sync(); return app.session.finality('vault').finalCount }, { timeout: 30_000, interval: 100 }).toBe(4)

    const recvKey = outboxReceiverKey({ domain: '/', topic: 'claims' })
    const outRows = [...app.session.settledEngine('vault')!.outboxRows().get(recvKey)!.values()]
    expect(outRows).toHaveLength(2)
    const rowA = outRows.find(r => (r.payload as { voucher: string }).voucher === 'A')!
    const rowB = outRows.find(r => (r.payload as { voucher: string }).voucher === 'B')!

    const zkRuntime = await loadZkSeat()
    const ownLogBytes = hexToBytes(app.logId)
    const canonicalCtx = outboxPurposeContext(['topic', 'claims'], { log: ownLogBytes, domain: 'vault', map: ['out', recvKey] })
    const purpose = blake3Sync(utf8('chronolog/private-outbox-claim/v1'))

    // 2. Prove `rowA` via REAL Plonky3 STARK `Shape::MapMessage` directly over `out/<recvKey>` (no list export!)
    const provedA = (await app.show('vault', [{ path: ['out', recvKey, rowA.id, 'head'], taker: null }], { self: true }))!
    const mapWitnessA = extractMapMessageWitness(provedA.rows[0]!.proof as Uint8Array, ['out', recvKey], rowA.id)

    // 2a. Forging a non-canonical context to try dodging open<->ZK nullifier unity MUST fail (`shown:proof`)!
    const wrongCtxBundle = await proveMapMessage({
      mapWitness: mapWitnessA,
      context: blake3Sync(utf8('rogue-context')),
      validAtMinute: Math.floor(Date.now() / 60_000),
      leastAmount: 400n,
      msgKind: 7,
      to: 55,
      purpose,
    }, zkRuntime)
    const badCtxOp = await app.submit({
      updates: [{ topic: 'claims', command: 'claimZk', input: {} }],
      refs: [{
        domain: 'vault',
        path: ['out', recvKey],
        once: ['topic', 'claims'],
        zk: { statement: wrongCtxBundle.statement, stark: wrongCtxBundle.proof },
      }],
    })
    expect((await badCtxOp.materialized()).rejectionCode).toBe('shown:proof')

    // 2b. Valid `Shape::MapMessage` claim via 1-call high-level `app.proveOutboxRef` + `app.write(..., { refs })`!
    const refA = (await app.proveOutboxRef({
      domain: 'vault',
      receiver: { domain: '/', topic: 'claims' },
      rowId: rowA.id,
      taker: 'claims',
      leastAmount: 400n,
      kind: 7,
      to: 55,
      purpose,
    }))!
    expect(refA).not.toBeNull()
    const expectedMarkA = bytesToHex(refA.zk!.statement.slice(35, 67))
    const okZkA = await app.write('claims', 'claimZk', {}, { refs: [refA] })
    expect((await okZkA.materialized()).outcome).toBe('accepted')

    // 2c. DUAL-BLIND COLLISION (ZK -> Open): trying to deliver the SAME `rowA` openly via `APPLY_OUTBOX` MUST fail with `shown:taken`!
    const openShownA = (await app.show('vault', [
      { path: ['out', recvKey, rowA.id], taker: ['topic', 'claims'] },
      { path: ['out', recvKey, rowA.id, 'source'], taker: null },
      { path: ['out', recvKey, rowA.id, 'head'], taker: null },
    ], { self: true }))!
    const collideOpenA = await app.submit({
      updates: [{ topic: 'claims', command: APPLY_OUTBOX, input: { items: [{ id: rowA.id, payload: rowA.payload }] } }],
      shown: openShownA,
    })
    expect((await collideOpenA.materialized()).rejectionCode).toBe('shown:taken')

    // 3. DUAL-BLIND COLLISION (Open -> ZK, WITH non-null `ends`!):
    //    First consume `rowB` openly via `APPLY_OUTBOX` -> ACCEPTED!
    const openShownB = (await app.show('vault', [
      { path: ['out', recvKey, rowB.id], taker: ['topic', 'claims'] },
      { path: ['out', recvKey, rowB.id, 'source'], taker: null },
      { path: ['out', recvKey, rowB.id, 'head'], taker: null },
    ], { self: true }))!
    const okOpenB = await app.submit({
      updates: [{ topic: 'claims', command: APPLY_OUTBOX, input: { items: [{ id: rowB.id, payload: rowB.payload }] } }],
      shown: openShownB,
    })
    expect((await okOpenB.materialized()).outcome).toBe('accepted')

    //    Now try claiming `rowB` via `Shape::MapMessage` ZK proof -> MUST fail with `shown:taken`!
    const provedB = (await app.show('vault', [{ path: ['out', recvKey, rowB.id, 'head'], taker: null }], { self: true }))!
    const mapWitnessB = extractMapMessageWitness(provedB.rows[0]!.proof as Uint8Array, ['out', recvKey], rowB.id)
    const bundleB = await proveMapMessage({
      mapWitness: mapWitnessB,
      context: canonicalCtx,
      validAtMinute: Math.floor(Date.now() / 60_000),
      leastAmount: 800n,
      msgKind: 7,
      to: 55,
      purpose,
    }, zkRuntime)
    const collideZkB = await app.submit({
      updates: [{ topic: 'claims', command: 'claimZk', input: {} }],
      refs: [{
        domain: 'vault',
        path: ['out', recvKey],
        once: ['topic', 'claims'],
        zk: { statement: bundleB.statement, stark: bundleB.proof },
      }],
    })
    expect((await collideZkB.materialized()).rejectionCode).toBe('shown:taken')

    // 4. Real Plonky3 STARK `Shape::Balance` (`kind=5`) via 1-call `app.proveBalanceRef` + `app.write(..., { refs })`!
    const balPath = ['export', 'vault/balances', 'byAccount'] as const
    const balRef = (await app.proveBalanceRef({
      domain: 'vault',
      path: [...balPath],
      key: 'alice',
      least: 100_000n,
      purpose: 'chronolog/tier-balance/v1',
    }))!
    expect(balRef).not.toBeNull()

    const okBal = await app.write('tier', 'qualify', { label: 'gold' }, { refs: [balRef] })
    expect((await okBal.materialized()).outcome).toBe('accepted')

    // Tampering `leastBalance` upward in the statement MUST be refused (`shown:proof`)!
    const inflatedStmt = balRef.zk!.statement.slice()
    inflatedStmt[129] = (inflatedStmt[129]! ^ 0x04) // bump threshold above 250,000
    const badBal = await app.write('tier', 'qualify', { label: 'platinum' }, {
      refs: [{
        domain: 'vault',
        path: [...balPath],
        zk: { statement: inflatedStmt, stark: balRef.zk!.stark },
      }],
    })
    expect((await badBal.materialized()).rejectionCode).toBe('shown:proof')

    // 5. Outbox status telemetry + the acknowledgement prunes BOTH ZK-claimed `rowA` and open-delivered `rowB`!
    await expect.poll(async () => { await app.sync(); return app.session.finality().finalCount }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(3)
    expect(app.status.outbox).toEqual({ pending: 0, ackDue: 2, lastError: null })
    expect((await ackDeliveredOutbox(app)).acked).toBe(2)
    await expect.poll(async () => { await app.sync(); return app.session.settledEngine('vault')!.outboxRows().size }, { timeout: 15_000, interval: 100 }).toBe(0)
    expect(app.status.outbox).toEqual({ pending: 0, ackDue: 0, lastError: null })
    expect(app.session.getEngine('vault').outboxRows().size).toBe(0)

    // 6. Blind public-only replica (zero `vault` group keys!) verifies both `claims` and `tier` identically!
    await app.sync()
    const guest = createLogIdentity()
    const pubReader = await LogApplicationSession.open({ genesis, identity: guest, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(pubReader)
    await pubReader.sync()
    expect(await pubReader.query('claims', null)).toEqual({
      zkClaims: [{ mark: expectedMarkA, least: '400', kind: 7, to: 55 }],
      openClaims: [{ voucher: 'B' }],
    })
    expect(await pubReader.query('tier', null)).toEqual({
      qualified: [{ label: 'gold', least: '100000' }],
    })
  }, 90_000)
})

it('gives a private row of the outbox once, also when what is shown beside it leads into the history', async () => {
  const owner = createLogIdentity(), service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() }), vaultKey = blake3Sync(utf8('vault-epoch-key'))
  const finality = notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 })
  const genesis = await createLog(host, {
    creator: owner, finality, trustedIssuers: [service.publicKeyHex], initialGroups: [groupEpoch('default', vaultKey)],
    settings: { vault: { readers: { group: 'default' } } },
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  app.session.setGroupKey('default', vaultKey)
  await app.sync()
  const put = async (code: string) => `cas:sha256-${await app.cas.put(utf8(code), [], 'public')}`
  const issuer = await put(`export default { reduce(state, tx) { return { ok: true, state: {}, outbox: [{ to: { domain: '/', topic: 'claims' }, slot: tx.payload.slot, payload: tx.payload.slot, amount: 5, kind: 7, receiver: 55, ends: null }] } }, query(s) { return s } }`)
  const claims = await put(`export default { reduce(state, tx) { return { ok: true, state: { got: [...(state.got || []), ...tx.payload.items.map(i => i.payload)] } } }, query(s) { return s } }`)
  expect(await app.session.bindTopic({ topic: 'vault/issuer', module: issuer, initialState: {} })).toMatchObject({ ok: true })
  expect(await app.session.bindTopic({ topic: 'claims', module: claims, initialState: {}, config: { takesOutboxFrom: ['self:vault/vault/issuer'] } })).toMatchObject({ ok: true })
  await app.sync()
  for (const slot of ['a', 'b']) await app.write('vault/issuer', 'emit', { slot })
  await expect.poll(async () => { await app.sync(); return app.session.finality('vault').finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

  const to = outboxReceiverKey({ domain: '/', topic: 'claims' }), rows = [...app.session.settledEngine('vault')!.outboxRows().get(to)!.values()]
  const claim = async (slot: string, beside: ShownRows['rows'] = [], instead?: ShownRows['rows'][number]) => {
    const { id, payload } = rows.find(r => r.payload === slot)!, path = ['out', to, id]
    const honest = (await app.show('vault', [{ path, taker: ['topic', 'claims'] }, { path: [...path, 'source'], taker: null }, { path: [...path, 'head'], taker: null }, ...beside], { self: true }))!
    // As somebody would make it by hand: another last row, with the same proof
    const shown = instead === undefined ? honest : { ...honest, rows: honest.rows.map(part => ({ ...part, rows: part.rows.with(-1, instead) })) }
    const { outcome, rejectionCode } = await (await app.submit({ updates: [{ topic: 'claims', command: APPLY_OUTBOX, input: { items: [{ id, payload }] } }], shown })).materialized()
    return rejectionCode ?? outcome
  }
  // The proof is a list of proofs then, and also when `history/list` itself is taken: its `ends` would lead into it
  const entry: ShownRows['rows'] = [{ path: ['history', 'list', 0], taker: null }], list = { path: ['history', 'list'], taker: ['topic', 'claims'] }
  expect([await claim('a'), await claim('a', entry), await claim('a', entry, list)]).toEqual(['accepted', 'shown:taken', 'shown:taken'])
  expect([await claim('b', entry), await claim('b')]).toEqual(['accepted', 'shown:taken'])
  expect(await app.query('claims', null)).toEqual({ got: ['a', 'b'] })
}, 60_000)
