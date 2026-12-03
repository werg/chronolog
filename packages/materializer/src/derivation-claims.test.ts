import type { SigningPrivateKey } from '@chronolog/protocol'
import { generateSigningKeyPair } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, utf8, type CborValue } from '@chronolog/canonical'
import {
  claimId,
  createDerivationChallenge,
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  genesisLogId,
  operationIdDigest,
  signClaim,
  signOperationCore,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type SignedClaim,
} from '@chronolog/protocol'
import {
  casRef,
  ContentAddressedStore,
  decodeDerivationNode,
  parseCasRef,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import {
  ClaimVerifier,
  derivationInputs,
  evaluateDerivation,
  openSaltedDerivationInput,
  QuickJsSandbox,
  saltedInputMatches,
  seedStandardModules,
  TopicKernel,
  type KernelOperationInput,
} from './index.js'

interface Key { readonly privateKey: SigningPrivateKey; readonly pk: string }
async function key(): Promise<Key> {
  const kp = await generateSigningKeyPair(true)
  return { privateKey: kp.privateKey, pk: bytesToHex(kp.publicKeyBytes) }
}

let nonce = 1
async function op(logId: Uint8Array, author: Key, ms: bigint, updates: OperationCore['updates']): Promise<KernelOperationInput> {
  const core: OperationCore = {
    version: 1, logId, author: Uint8Array.from(Buffer.from(author.pk, 'hex')), operationId: `op-${nonce}`, authorTimestampMs: ms,
    nonce: new Uint8Array(16).fill(nonce++ % 250 + 1), visibility: 'public', updates,
  }
  const signed = await signOperationCore(core, author.privateKey)
  return { opId: operationIdDigest(signed.coreBytes), core }
}

/** A pure in-sandbox builder: wraps an input expression into a module. */
const EXPR_BUILDER = `
import { get, put } from 'chronolog:cas';
export default {
  derive(payload) {
    const raw = JSON.parse(get(payload.inputs.expr));
    let expr = '';
    for (let i = 0; i < raw.bytesHex.length; i += 2) expr += String.fromCharCode(parseInt(raw.bytesHex.slice(i, i + 2), 16));
    return { output: 'cas:sha256-' + put('export default { reduce(s, tx) { return { ok: true, state: (' + expr + ') }; } };', []) };
  },
};`

async function fixture(options: { readonly builders?: JsonValue } = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const [admin, builder, liar, verifierA, verifierB, verifierC, writer] = await Promise.all([key(), key(), key(), key(), key(), key(), key()])
  const builderPkg = await putPackageDag(cas, { name: 'expr-builder', files: { 'index.js': EXPR_BUILDER }, builtins: ['chronolog:cas'] })
  const exprRef = casRef(await cas.put(utf8('(s || 0) + tx.payload.v * 2'), [], 'public'))
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile: 'quickjs-inline', fn: builderPkg.ref, inputs: [{ name: 'expr', ref: exprRef }], params: {},
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000 }, verifiable: true,
  })
  const sandbox = new QuickJsSandbox()
  let recomputations = 0
  const recompute = async (drvRef: string): Promise<string> => {
    recomputations++
    return (await evaluateDerivation({ drvRefOrHash: drvRef, cas, sandbox, skipMemo: true })).outputRef
  }
  const honest = await recompute(drv.ref)
  recomputations = 0
  const forgedOutput = casRef(await cas.put(utf8('export default { reduce() { return { ok: true, state: "backdoor" }; } };'), [], 'public'))
  const member = (k: Key, administrator = false) => [k.pk, { publicKey: k.pk, reader: true, writer: true, administrator, publisher: administrator }]
  const genesis: LogGenesis = {
    version: 1, privateLog: false, limits: DEFAULT_GENESIS_LIMITS, salt: new Uint8Array(16).fill(9),
    initialTopics: {
      $admission: { members: Object.fromEntries([member(admin, true), ...[builder, liar, verifierA, verifierB, verifierC, writer].map(k => member(k))]), admission: null },
      $builders: options.builders ?? {
        builders: [builder.pk, liar.pk].sort(), verifiers: [verifierA.pk, verifierB.pk, verifierC.pk].sort(), threshold: 1, quorum: 2,
      },
      $reducers: {
        runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
        imports: { ...await seedStandardModules(cas) },
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
          $reducers: { module: 'chronolog/builders', export: 'attestedReducers' },
          $builders: { module: 'chronolog/builders', export: 'attestedBuilders' },
          $publications: { module: 'chronolog/publications', export: 'signedReleases' },
        },
      },
    },
  }
  const logId = genesisLogId(encodeLogGenesis(genesis))
  const claim = (k: Key, outputRef: string, kind: 'build' | 'publication' = 'build', drvRef = drv.ref): Promise<SignedClaim> =>
    signClaim({ kind, drvRef, outputRef, runtime: 'quickjs-ng' }, k.pk, k.privateKey)
  return {
    cas, sandbox, genesis, logId, drv, honest, forgedOutput, recompute, claim, op: (a: Key, ms: bigint, u: OperationCore['updates']) => op(logId, a, ms, u),
    keys: { admin, builder, liar, verifierA, verifierB, verifierC, writer },
    get recomputations() { return recomputations },
    kernel: () => new TopicKernel({ genesis, cas }),
  }
}

describe('unified derivation claims, challenges and sanctions', () => {
  it('a trust client stays on the fast path: an authorized claim is used with zero recomputation', async () => {
    const f = await fixture()
    const verifier = new ClaimVerifier({ mode: 'trust', recompute: f.recompute, authorized: c => c.signer === f.keys.builder.pk })
    const resolved = await verifier.resolve(f.drv.ref, [await f.claim(f.keys.builder, f.honest)])
    expect(resolved).toMatchObject({ source: 'claim', outputRef: f.honest, verified: false })
    expect(f.recomputations).toBe(0)
    expect(verifier.recomputations).toBe(0)
    // A claim whose signer the policy does not authorize is recomputed, refuted and its signer distrusted.
    expect((await verifier.resolve(f.drv.ref, [await f.claim(f.keys.liar, f.forgedOutput)])).source).toBe('recomputed')
    expect(verifier.isDistrusted(f.keys.liar.pk)).toBe(true)
    f.sandbox.dispose()
  })

  it('a refuted build claim: the cautious client uses its own output, distrusts the signer, and the log sanctions it', async () => {
    const f = await fixture()
    const { liar, builder, writer, verifierA, verifierB } = f.keys
    const lie = await f.claim(liar, f.forgedOutput)
    const mismatches: string[] = []
    const verifier = new ClaimVerifier({ mode: 'full', recompute: f.recompute, authorized: () => true, onMismatch: m => mismatches.push(m.claimId) })
    const resolved = await verifier.resolve(f.drv.ref, [lie])
    expect(resolved.source).toBe('recomputed')
    expect(resolved.outputRef).toBe(f.honest)
    expect(resolved.outputRef).not.toBe(f.forgedOutput)
    expect(mismatches).toEqual([claimId(lie)])
    expect(verifier.distrusted.get(liar.pk)).toBe(claimId(lie))
    // A sample client with a contradicting honest claim also recomputes (conflict forces verification).
    const sampler = new ClaimVerifier({ mode: 'sample', sampleRate: 0, recompute: f.recompute, authorized: () => true })
    expect((await sampler.resolve(f.drv.ref, [lie, await f.claim(builder, f.honest)])).outputRef).toBe(f.honest)

    // On-log: the liar's claim still installs the forged module (threshold 1) ...
    const kernel = f.kernel()
    const install = await f.op(liar, 100n, [{ topic: '$reducers', input: {
      imports: { '@app/x': f.forgedOutput }, topics: { x: { module: '@app/x', derivation: f.drv.ref } }, attestations: [lie] as unknown as JsonValue,
    } }])
    // ... a writer who re-derived challenges it, and two independent verifiers co-sign the recomputation.
    const challenge = await f.op(writer, 200n, [{ topic: '$builders', input: ClaimVerifier.challengeFor(
      { claim: lie, claimId: claimId(lie), drvRef: f.drv.ref, claimedOutput: f.forgedOutput, recomputedOutput: f.honest }, writer.pk,
    ) as unknown as JsonValue }])
    const voteA = await f.op(writer, 300n, [{ topic: '$builders', input: { action: 'attest', challenge: claimId(lie), claims: [await f.claim(verifierA, f.honest)] as unknown as JsonValue } }])
    const result1 = await kernel.materialize([install, challenge, voteA])
    expect(result1.outcomes.map(o => o.outcome)).toEqual(['accepted', 'accepted', 'accepted'])
    expect(await kernel.query('$builders', { kind: 'distrusted', signer: liar.pk })).toBe(false) // one verifier never decides
    const voteB = await f.op(verifierB, 400n, [{ topic: '$builders', input: { action: 'attest', challenge: claimId(lie), claims: [await f.claim(verifierB, f.honest)] as unknown as JsonValue } }])
    // After the refutation the liar's claims are ignored: a new install with only its claim fails.
    const again = await f.op(liar, 500n, [{ topic: '$reducers', input: {
      imports: { '@app/y': f.forgedOutput }, topics: { y: { module: '@app/y' } }, attestations: [await f.claim(liar, f.forgedOutput)] as unknown as JsonValue,
    } }])
    const result2 = await kernel.materialize([install, challenge, voteA, voteB, again])
    expect(result2.outcomes.at(-2)!.outcome).toBe('accepted')
    expect(result2.outcomes.at(-1)!).toMatchObject({ outcome: 'rejected', rejectionCode: 'build_attestation_threshold_unmet' })
    expect(await kernel.query('$builders', { kind: 'challenge', id: claimId(lie) })).toMatchObject({ status: 'claim-refuted', resolvedOutput: f.honest })
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([liar.pk])
    // The on-log sanction reaches every client's verifier.
    const onLog = new ClaimVerifier({ mode: 'trust', recompute: f.recompute, authorized: () => true, distrusted: () => (kernel.topic('$builders') as { distrusted: Record<string, unknown> }).distrusted ? Object.keys((kernel.topic('$builders') as { distrusted: Record<string, unknown> }).distrusted) : [] })
    expect((await onLog.resolve(f.drv.ref, [await f.claim(liar, f.forgedOutput)])).outputRef).toBe(f.honest)
    kernel.sandbox.dispose()
    f.sandbox.dispose()
  })

  it('a false challenge sanctions the challenger (revoke-role), and parties or a single key can never resolve', async () => {
    const f = await fixture()
    const { builder, liar, writer, verifierA, verifierB, admin } = f.keys
    const cfg = await f.op(admin, 50n, [{ topic: '$builders', input: {
      builders: [builder.pk, liar.pk], verifiers: [verifierA.pk, verifierB.pk], quorum: 2, sanctions: { onFalseChallenge: 'revoke-role' },
    } }])
    const truth = await f.claim(builder, f.honest)
    const id = claimId(truth)
    // The liar (a builder) falsely challenges an honest claim.
    const challenge = await f.op(liar, 100n, [{ topic: '$builders', input: createDerivationChallenge(truth, f.forgedOutput, liar.pk) as unknown as JsonValue }])
    const selfVote = await f.op(liar, 150n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(liar, f.forgedOutput)] as unknown as JsonValue } }])
    const signerVote = await f.op(builder, 160n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(builder, f.honest)] as unknown as JsonValue } }])
    const outsider = await f.op(writer, 170n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(writer, f.honest)] as unknown as JsonValue } }])
    const quorumTooLow = await f.op(admin, 180n, [{ topic: '$builders', input: { quorum: 1 } }])
    const adminVote = await f.op(admin, 190n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(admin, f.honest)] as unknown as JsonValue } }])
    const kernel = f.kernel()
    const r1 = await kernel.materialize([cfg, challenge, selfVote, signerVote, outsider, quorumTooLow, adminVote])
    expect(r1.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual([
      'accepted', 'accepted', 'party_cannot_verify', 'party_cannot_verify', 'verifier_not_eligible', 'invalid_builders_input', 'accepted',
    ])
    expect(await kernel.query('$builders', { kind: 'challenge', id })).toMatchObject({ status: 'open' }) // one admin vote is not a quorum
    const vote = await f.op(verifierA, 200n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(verifierA, f.honest)] as unknown as JsonValue } }])
    await kernel.materialize([cfg, challenge, selfVote, signerVote, outsider, quorumTooLow, adminVote, vote])
    expect(await kernel.query('$builders', { kind: 'challenge', id })).toMatchObject({ status: 'claim-upheld', resolvedOutput: f.honest })
    const state = kernel.topic('$builders') as { builders: string[]; distrusted: Record<string, { reason: string }> }
    expect(Object.keys(state.distrusted)).toEqual([liar.pk])
    expect(state.distrusted[liar.pk]!.reason).toBe('false-challenge')
    expect(state.builders).toEqual([builder.pk]) // role revoked
    // A sanctioned challenger cannot challenge again.
    const other = await f.claim(builder, f.honest, 'build', casRef('ab'.repeat(32)))
    const retry = await f.op(liar, 300n, [{ topic: '$builders', input: createDerivationChallenge(other, f.forgedOutput, liar.pk) as unknown as JsonValue }])
    const r2 = await kernel.materialize([cfg, challenge, selfVote, signerVote, outsider, quorumTooLow, adminVote, vote, retry])
    expect(r2.outcomes.at(-1)).toMatchObject({ outcome: 'rejected', rejectionCode: 'challenger_distrusted' })
    kernel.sandbox.dispose()
    f.sandbox.dispose()
  })

  it('administrators manage builders with addBuilder / removeBuilder / setPolicy', async () => {
    const f = await fixture()
    const { admin, writer, verifierA } = f.keys
    const ops = [
      await f.op(admin, 10n, [{ topic: '$builders', input: { action: 'addBuilder', publicKey: writer.pk } }]),
      await f.op(admin, 20n, [{ topic: '$builders', input: { action: 'removeBuilder', publicKey: f.keys.liar.pk } }]),
      await f.op(admin, 30n, [{ topic: '$builders', input: { action: 'setPolicy', threshold: 2, quorum: 3 } }]),
      await f.op(verifierA, 40n, [{ topic: '$builders', input: { action: 'addBuilder', publicKey: verifierA.pk } }]),
    ]
    const kernel = f.kernel()
    const r = await kernel.materialize(ops)
    expect(r.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual(['accepted', 'accepted', 'accepted', 'admin_required'])
    expect(kernel.topic('$builders')).toMatchObject({ builders: [f.keys.builder.pk, writer.pk].sort(), threshold: 2, quorum: 3 })
    kernel.sandbox.dispose()
    f.sandbox.dispose()
  })

  it('a verdict overturned by a later challenge round swaps the sanctions, and an identical re-challenge is rejected', async () => {
    const f = await fixture()
    const { builder, liar, verifierA, verifierB, verifierC, admin, writer } = f.keys
    const truth = await f.claim(builder, f.honest)
    const id = claimId(truth)
    const vote = async (k: Key, out: string) => f.claim(k, out)
    const ops = [
      await f.op(liar, 100n, [{ topic: '$builders', input: createDerivationChallenge(truth, f.forgedOutput, liar.pk) as unknown as JsonValue }]),
      // Two verifiers running a buggy replay agree with the challenger: the honest builder is sanctioned.
      await f.op(writer, 200n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await vote(verifierA, f.forgedOutput), await vote(verifierC, f.forgedOutput)] as unknown as JsonValue } }]),
      // An identical re-challenge (the same verifiers, runtimes and no new evidence) changes nothing.
      await f.op(writer, 300n, [{ topic: '$builders', input: { action: 'reopen', challenge: id, claims: [await vote(verifierA, f.forgedOutput), await vote(verifierC, f.forgedOutput)] as unknown as JsonValue } }]),
      // New verifiers reopen it and settle the truth.
      await f.op(builder, 400n, [{ topic: '$builders', input: { action: 'reopen', challenge: id, claims: [await vote(verifierB, f.honest), await vote(admin, f.honest)] as unknown as JsonValue } }]),
    ]
    const kernel = f.kernel()
    const r = await kernel.materialize(ops.slice(0, 2))
    expect(r.outcomes.map(o => o.outcome)).toEqual(['accepted', 'accepted'])
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([builder.pk])
    const r2 = await kernel.materialize(ops)
    expect(r2.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual(['accepted', 'accepted', 'reopen_not_new', 'accepted'])
    expect(await kernel.query('$builders', { kind: 'challenge', id })).toMatchObject({ status: 'claim-upheld', resolvedOutput: f.honest, rounds: [{ status: 'claim-refuted' }] })
    // The builder is cleared; the false challenger and both wrong verifiers are sanctioned instead.
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([liar.pk, verifierA.pk, verifierC.pk].sort())
    const log = (kernel.topic('$builders') as { sanctionLog: { action: string; signer: string }[] }).sanctionLog
    expect(log.filter(e => e.signer === builder.pk).map(e => e.action)).toEqual(['sanction', 'lift'])
    // Every peer agrees, whatever the arrival order.
    const other = f.kernel()
    for (const o of [...ops].reverse()) await other.materialize([o])
    await other.materialize(ops)
    expect(other.topic('$builders')).toEqual(kernel.topic('$builders'))
    kernel.sandbox.dispose(); other.sandbox.dispose(); f.sandbox.dispose()
  })

  it('a known-bug declaration pardons everyone a verdict sanctioned and flags the derivations for re-verification', async () => {
    const f = await fixture()
    const { builder, liar, verifierA, verifierC, admin, writer } = f.keys
    const truth = await f.claim(builder, f.honest)
    const id = claimId(truth)
    const fn = f.drv.derivation.fn
    const ops = [
      await f.op(liar, 100n, [{ topic: '$builders', input: createDerivationChallenge(truth, f.forgedOutput, liar.pk) as unknown as JsonValue }]),
      await f.op(writer, 200n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(verifierA, f.forgedOutput), await f.claim(verifierC, f.forgedOutput)] as unknown as JsonValue } }]),
      await f.op(writer, 300n, [{ topic: '$builders', input: { action: 'fault', fn, challenges: [id] } }]),
      await f.op(admin, 400n, [{ topic: '$builders', input: { action: 'fault', fn, challenges: [id], notes: 'replay engine bug #12' } }]),
    ]
    const kernel = f.kernel()
    const r = await kernel.materialize(ops)
    expect(r.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual(['accepted', 'accepted', 'admin_required', 'accepted'])
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([]) // pardoned, nobody sanctioned instead
    expect(await kernel.query('$builders', { kind: 'challenge', id })).toMatchObject({ status: 'faulted', fault: fn })
    const faults = await kernel.query('$builders', { kind: 'faults' }) as Record<string, unknown>
    expect(Object.keys(faults)).toEqual([fn])
    // A trust client re-derives every derivation using the faulted fn, even under an authorized claim.
    const fnOf = async (drvRef: string) => decodeDerivationNode((await f.cas.get(parseCasRef(drvRef)))!.bytes).fn
    const verifier = new ClaimVerifier({ mode: 'trust', recompute: f.recompute, authorized: () => true, reverify: async drvRef => Object.hasOwn(faults, await fnOf(drvRef)) })
    expect(await verifier.resolve(f.drv.ref, [truth])).toMatchObject({ source: 'recomputed', outputRef: f.honest })
    expect(verifier.recomputations).toBe(1)
    kernel.sandbox.dispose(); f.sandbox.dispose()
  })

  it('resolves deterministically across peers regardless of arrival order', async () => {
    const f = await fixture()
    const { liar, writer, verifierA, verifierB, verifierC } = f.keys
    const lie = await f.claim(liar, f.forgedOutput)
    const id = claimId(lie)
    const ops = [
      await f.op(writer, 100n, [{ topic: '$builders', input: createDerivationChallenge(lie, f.honest, writer.pk) as unknown as JsonValue }]),
      await f.op(verifierA, 200n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(verifierA, f.honest)] as unknown as JsonValue } }]),
      // A dissenting verifier sides with the liar before the quorum lands: it is sanctioned too.
      await f.op(verifierC, 250n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(verifierC, f.forgedOutput)] as unknown as JsonValue } }]),
      await f.op(verifierB, 300n, [{ topic: '$builders', input: { action: 'attest', challenge: id, claims: [await f.claim(verifierB, f.honest)] as unknown as JsonValue } }]),
    ]
    const a = f.kernel(), b = f.kernel()
    await a.materialize(ops)
    for (const o of [...ops].reverse()) await b.materialize([o])
    await b.materialize(ops)
    expect(a.revision('local').stateRoot).toBe(b.revision('local').stateRoot)
    expect(a.topic('$builders')).toEqual(b.topic('$builders'))
    expect(await a.query('$builders', { kind: 'distrusted' })).toEqual([liar.pk, verifierC.pk].sort())
    a.sandbox.dispose(); b.sandbox.dispose(); f.sandbox.dispose()
  })

  it('publications reference {treeRoot, derivation} with a publication claim; policy can require verifiable builds', async () => {
    const f = await fixture()
    const { admin } = f.keys
    const tree = await putTreeDag(f.cas, { 'index.html': '<h1>hi</h1>' }, 'public')
    const external = await putDerivationNode(f.cas, {
      format: 'chronolog-drv/v2', profile: 'external', fn: casRef('cd'.repeat(32)), inputs: [{ name: 'src', ref: tree.ref }], params: { tool: 'vite' },
      limits: { maxMemoryBytes: 1024, maxFuel: 1 }, verifiable: false,
    })
    const verifiable = await putDerivationNode(f.cas, {
      format: 'chronolog-drv/v2', profile: 'quickjs-inline', fn: f.drv.derivation.fn, inputs: [{ name: 'src', ref: tree.ref }], params: {},
      limits: { maxMemoryBytes: 1024, maxFuel: 1 }, verifiable: true,
    })
    const publish = async (ms: bigint, drvRef?: string, claimed = tree.ref) => f.op(admin, ms, [{ topic: '$publications', input: {
      action: 'publish', entry: 'index.html', treeRoot: tree.ref,
      files: [{ path: 'index.html', hash: 'ee'.repeat(32), size: 11, type: 'text/html' }],
      ...(drvRef === undefined ? {} : { derivation: drvRef, claim: await f.claim(admin, claimed, 'publication', drvRef) as unknown as JsonValue }),
    } }])
    // Not a drv node, though its bytes end like one marked `verifiable: true`: the full decode refuses it.
    const forgedNode = casRef(await f.cas.put(encodeCanonicalCbor(new Map<string, CborValue>([['format', 'x'], ['verifiable', true]])), [], 'public'))
    const require = await f.op(admin, 400n, [{ topic: '$builders', input: { requireVerifiable: { publications: true } } }])
    const ops = [
      await publish(100n, external.ref),
      await publish(200n, external.ref, casRef('ff'.repeat(32))),
      await publish(300n),
      require,
      await publish(500n),
      await publish(600n, external.ref),
      await publish(650n, forgedNode),
      await publish(700n, verifiable.ref),
    ]
    const kernel = f.kernel()
    const r = await kernel.materialize(ops)
    expect(r.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual([
      'accepted', 'publication_claim_mismatch', 'accepted', 'accepted',
      'publication_derivation_required', 'publication_derivation_not_verifiable', 'publication_derivation_not_verifiable', 'accepted',
    ])
    expect((kernel.topic('$publications') as { branches: { main: { current: { derivation: string; treeRoot: string } } } }).branches.main.current).toMatchObject({ derivation: verifiable.ref, treeRoot: tree.ref })
    kernel.sandbox.dispose()
    f.sandbox.dispose()
  })

  it('an external (non-reproducible) derivation is trust-only: verifiers cannot recompute it', async () => {
    const f = await fixture()
    const external = await putDerivationNode(f.cas, {
      format: 'chronolog-drv/v2', profile: 'external', fn: casRef('cd'.repeat(32)), inputs: [], params: {}, limits: { maxMemoryBytes: 1024, maxFuel: 1 }, verifiable: false,
    })
    expect(() => decodeDerivationNode(new Uint8Array([0xa0]))).toThrow()
    await expect(f.recompute(external.ref)).rejects.toThrow('DRV_NOT_VERIFIABLE')
    const claim = await f.claim(f.keys.builder, f.honest, 'build', external.ref)
    const full = new ClaimVerifier({ mode: 'full', recompute: f.recompute, authorized: () => true })
    const trust = new ClaimVerifier({ mode: 'trust', recompute: f.recompute, authorized: () => true })
    expect(await trust.resolve(external.ref, [claim])).toMatchObject({ source: 'claim', verified: false })
    await expect(full.resolve(external.ref, [claim])).rejects.toThrow('DRV_NOT_VERIFIABLE')
    const none = new ClaimVerifier({ mode: 'full', recompute: f.recompute })
    await expect(none.resolve(external.ref, [claim])).rejects.toThrow('DRV_NOT_VERIFIABLE')
    await expect(putDerivationNode(f.cas, { ...external.derivation, verifiable: true })).rejects.toThrow('DRV_VERIFIABLE_INVALID')
    f.sandbox.dispose()
  })
})

describe('salted private derivation inputs', () => {
  it('a salted input is unreadable without the epoch key and verifiable with it; a public node rejects unsalted private inputs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const secret = await putTreeDag(cas, { 'notes.md': 'private draft' }, 'private')
    const guess = await putTreeDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), { 'notes.md': 'private draft' }, 'private')
    expect(guess.ref).toBe(secret.ref) // an outsider can compute the plaintext hash of a guess ...
    const group = 'aa'.repeat(32)
    const epochKey = crypto.getRandomValues(new Uint8Array(32))
    const fn = casRef(await cas.put(utf8('builder'), [], 'public'))
    const base = { format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn, params: {}, limits: { maxMemoryBytes: 1024, maxFuel: 1 }, verifiable: true } as const
    await expect(putDerivationNode(cas, { ...base, inputs: [{ name: 'src', ref: secret.ref }] }, 'public')).rejects.toThrow('DRV_PRIVATE_INPUT_UNSALTED:src')

    const inputs = await derivationInputs([{ name: 'src', ref: secret.ref, private: { group, epoch: 3, epochKey } }, { name: 'tool', ref: fn }])
    const drv = await putDerivationNode(cas, { ...base, inputs }, 'public')
    const bytes = (await cas.get(drv.hash, 'public'))!.bytes
    const node = decodeDerivationNode(bytes)
    const salted = node.inputs.find(i => i.name === 'src')!
    expect('salted' in salted && salted).toMatchObject({ group, epoch: 3 })
    // ... but the public node neither contains nor links it.
    expect(Buffer.from(bytes).toString('hex')).not.toContain(secret.hash)
    expect((await cas.get(drv.hash, 'public'))!.links).not.toContain(secret.hash)
    if (!('salted' in salted)) throw new Error('unreachable')
    expect(salted.salted).not.toBe(secret.hash)
    // Without the key: unreadable. With a wrong key: rejected.
    await expect(openSaltedDerivationInput(salted, () => null)).rejects.toThrow('DRV_SALT_KEY_MISSING')
    await expect(openSaltedDerivationInput(salted, () => crypto.getRandomValues(new Uint8Array(32)))).rejects.toThrow('DRV_SALT_OPEN_FAILED')
    // With the key: opens to the exact ref, and a member can check a candidate.
    expect(await openSaltedDerivationInput(salted, (g, e) => g === group && e === 3 ? epochKey : null)).toBe(secret.ref)
    expect(await saltedInputMatches(salted, secret.ref, epochKey)).toBe(true)
    expect(await saltedInputMatches(salted, fn, epochKey)).toBe(false)
    // Deterministic: every member salting the same input builds the same node.
    const again = await derivationInputs([{ name: 'tool', ref: fn }, { name: 'src', ref: secret.ref, private: { group, epoch: 3, epochKey } }])
    expect((await putDerivationNode(cas, { ...base, inputs: again }, 'public')).hash).toBe(drv.hash)
  })
})
