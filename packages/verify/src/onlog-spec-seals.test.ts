import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, checkSealsMonotonicity, createDerivationChallenge, signClaim, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putDerivationNode, putPackageDag } from '@chronolog/records'
import { effectiveBindingIdentity, QuickJsSandbox, reduceMonotonicSealsCore, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { packReducers } from '@chronolog/pack'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { verifyReducerPackage } from './reducer.js'

const closes: Array<() => Promise<void>> = []
afterEach(async () => {
  for (const c of closes.splice(0).reverse()) {
    try { await c() } catch { /* ignore */ }
  }
})

async function submitAndOutcome(session: ApplicationSession, updates: readonly TopicUpdate[]) {
  const op = await session.submit({ updates, awaitMaterialized: true })
  try {
    return await op.materialized({ timeoutMs: 1500 })
  } catch (err) {
    throw new Error(`submitAndOutcome timed out: pending=${JSON.stringify(session.status.pendingDependencies)} err=${String(err)}`, { cause: err })
  }
}

const SHOPPING_V1 = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'add' && typeof p.item === 'string' && p.item.length > 0) {
      return { ok: true, state: { items: cur.items.concat([p.item]).slice(-50) } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`

const SHOPPING_V2 = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'add' && typeof p.item === 'string' && p.item.length > 0) {
      const next = cur.items.includes(p.item) ? cur.items : cur.items.concat([p.item]).slice(-50);
      return { ok: true, state: { items: next } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`

const CRASHING_AGENT_REDUCER = `
export default {
  reduce(state, tx) {
    return { ok: true, state: tx.payload.deeply.nested.crash };
  }
};
`

const AMBIENT_IMPORT_REDUCER = `
import helper from 'ambient/helper';
export default {
  reduce(state, tx) { return { ok: true, state: helper(state, tx.payload) }; }
};
`

describe('Phase 1 & 2 — Tier 0 Pack DX, $seals.specs Ratchets, closedImports, Refutation & Paranoid Escalation', () => {
  it('Tier 0 packReducers({ verify: true }) emits unsigned quickjs-inline derivations and rejects crashing agent reducers', async () => {
    const packed = await packReducers({
      entries: {
        'app/shopping': { source: SHOPPING_V1, name: 'shopping', version: '1.0.0' },
      },
      verify: { seeds: [1, 2], runsPerSeed: 6, maxSteps: 5 },
    })
    const entry = packed.entries['app/shopping']!
    expect(entry.verifyDrvRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResultRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResult?.verdict).toBe('passed-bounded')
    expect(packed.lockfile.packages['app/shopping']?.verifyDrvRef).toBe(entry.verifyDrvRef)

    await expect(packReducers({
      entries: {
        'app/broken': { source: CRASHING_AGENT_REDUCER, name: 'broken', version: '1.0.0' },
      },
      verify: { seeds: [1], runsPerSeed: 4, maxSteps: 3 },
    })).rejects.toThrow(/PACK_VERIFY_REFUTED:app\/broken/u)
  })

  it('enforces $seals.specs (immediate in-loop gate, closedImports, advisory vs freeze vs paranoid, fault & constitutional sealed mode)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const outsider = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg1 = await putPackageDag(cas, {
      name: 'shopping-v1',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const pkg2 = await putPackageDag(cas, {
      name: 'shopping-v2',
      files: { 'index.js': utf8(SHOPPING_V2) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const ambientPkg = await putPackageDag(cas, {
      name: 'ambient-bad',
      files: { 'index.js': utf8(AMBIENT_IMPORT_REDUCER) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const helperPkg = await putPackageDag(cas, {
      name: 'ambient-helper',
      files: { 'index.js': utf8('export default function h(s) { return s || 1; }') },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const pkgCasNodes = await cas.collectSubgraph([pkg1.hash, pkg2.hash, ambientPkg.hash, helperPkg.hash])
    const created = await createLogGenesis({
      creator: {
        publicKey: admin.identity.publicKey,
        wrapKey: admin.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      members: [
        { publicKey: verifierA.identity.publicKey, wrapKey: verifierA.wrapKey.publicKey, reader: true, writer: true },
        { publicKey: verifierB.identity.publicKey, wrapKey: verifierB.wrapKey.publicKey, reader: true, writer: true },
        { publicKey: outsider.identity.publicKey, wrapKey: outsider.wrapKey.publicKey, reader: true, writer: true },
      ],
      privateLog: false,
      builders: { builders: [admin.identity.publicKey] },
      imports: { 'ambient/helper': 'export default function h(s) { return s || 1; }' },
      topics: {
        shopping: { module: pkg1.ref, closedImports: true },
        ambientTest: { module: ambientPkg.ref, closedImports: true },
      },
    })

    const session = await createApplicationSession({
      device: admin,
      genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...pkgCasNodes],
    })
    closes.push(() => session.close())

    // 1. Verify closedImports forbids fallback to ambient `$reducers.imports`!
    const ambientWrite = await submitAndOutcome(session, [{ topic: 'ambientTest', input: {} }])
    expect(ambientWrite?.outcome).toBe('rejected')
    expect(ambientWrite?.rejectionCode).toMatch(/vm:module_load_error|reducer:crash/u)

    // 2. Configure $builders with verifiers A & B (quorum 2, threshold 1).
    const cfgRes = await submitAndOutcome(session, [{
      topic: '$builders',
      input: {
        action: 'configure',
        builders: [admin.identity.publicKey],
        verifiers: [verifierA.identity.publicKey, verifierB.identity.publicKey, outsider.identity.publicKey],
        threshold: 1,
        quorum: 2,
      },
    }])
    expect(cfgRes?.outcome).toBe('accepted')

    // 3. Reject `tla-trace` as a spec seal!
    const badTraceSeal = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'shopping',
        specId: 'bad-trace',
        kind: 'tla-trace',
        specRef: pkg1.ref,
        engineRef: pkg1.ref,
        obligations: ['determinism'],
      },
    }])
    expect(badTraceSeal?.outcome).toBe('rejected')
    expect(badTraceSeal?.rejectionCode).toBe('seal_trace_not_eligible')

    // 4. Compute deterministic `chronolog-prop-qjs` verification for pkg1 bound to shopping's effectiveBindingIdentity.
    const currentReducers = (await session.readView()).topic('$reducers')!
    const bindingIdV1 = effectiveBindingIdentity(currentReducers, 'shopping')
    const v1 = await verifyReducerPackage({
      cas,
      targetRef: pkg1.ref,
      bindingIdentity: bindingIdV1,
      seeds: [1, 2],
      runsPerSeed: 4,
      maxSteps: 4,
    })
    expect(v1.result.verdict).toBe('passed-bounded')
    const v1Nodes = await cas.collectSubgraph([v1.drvHash, v1.outputHash])
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: v1Nodes, retentions: [], evidence: [] })

    const claimV1 = await signClaim({
      kind: 'verify',
      drvRef: v1.drvRef,
      outputRef: v1.outputRef,
      runtime: 'chronolog-prop-qjs/v1',
    }, verifierA.identity.publicKey, verifierA.identity.privateKey)

    const bindV1 = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: pkg1.ref,
            closedImports: true,
            verifications: { 'core-props': { drvRef: v1.drvRef, outputRef: v1.outputRef } },
          },
        },
      },
    }])
    expect(bindV1?.outcome).toBe('accepted')

    const installSeal = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'shopping',
        specId: 'core-props',
        kind: 'prop-suite',
        specRef: pkg1.ref,
        engineRef: v1.engineRef,
        obligations: ['determinism', 'json_safety', 'no_crash_on_fuzz'],
        requireVerifiable: true,
        governance: 'builders',
        onRefuted: 'advisory',
        attestations: [claimV1 as unknown as JsonValue],
      },
    }])
    expect(installSeal?.outcome).toBe('accepted')

    // 5. Unrelated `$reducers.imports` edit MUST succeed because `shopping` uses `closedImports: true`!
    const unrelatedImport = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: { imports: { 'other/mod': pkg2.ref } },
    }])
    expect(unrelatedImport?.outcome).toBe('accepted')

    // 6. Immediate in-loop gate: multi-update control op trying to swap shopping to unverified pkg2 MUST reject immediately!
    const unverifiedUpgrade = await submitAndOutcome(session, [
      { topic: '$reducers', input: { topics: { shopping: { module: pkg2.ref, closedImports: true } } } },
      { topic: '$builders', input: { action: 'configure', quorum: 3 } },
    ])
    expect(unverifiedUpgrade?.outcome).toBe('rejected')
    expect(unverifiedUpgrade?.rejectionCode).toBe('seal:spec_verification_missing')

    // 7. Tightened `fault`: admin CANNOT declare fault with empty `challenges: []` on a sealed `engineRef`!
    const emptyFault = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'fault', fn: v1.engineRef, challenges: [] },
    }])
    expect(emptyFault?.outcome).toBe('rejected')
    expect(emptyFault?.rejectionCode).toBe('fault_requires_challenges_for_sealed_engine')

    // 8. Refute claimV1 via $builders quorum (verifierB + outsider agree on different output) -> ADVISORY mode!
    const altOutput = pkg2.ref
    const chInput = createDerivationChallenge(claimV1, altOutput, admin.identity.publicKey)
    const openCh = await submitAndOutcome(session, [{
      topic: '$builders',
      input: chInput as unknown as JsonValue,
    }])
    expect(openCh?.outcome).toBe('accepted')

    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!
    const voteB = await signClaim({ kind: 'verify', drvRef: v1.drvRef, outputRef: altOutput, runtime: 'v1' }, verifierB.identity.publicKey, verifierB.identity.privateKey)
    const voteOut = await signClaim({ kind: 'verify', drvRef: v1.drvRef, outputRef: altOutput, runtime: 'v1' }, outsider.identity.publicKey, outsider.identity.privateKey)
    const settleCh = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'attest', challenge: chId, claims: [voteB as unknown as JsonValue, voteOut as unknown as JsonValue] },
    }])
    expect(settleCh?.outcome).toBe('accepted')

    // Under default `onRefuted: 'advisory'` (non-paranoid), status flags `refutedBindings` BUT shopping list writes still work (admins decide)!
    expect(session.status.refutedBindings?.some(r => r.topic === 'shopping' && !r.frozen)).toBe(true)
    const writeAdvisory = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'eggs' } }])
    expect(writeAdvisory?.outcome).toBe('accepted')

    // 9. Escalate to `$admission.mode = 'paranoid'` -> automatically freezes refuted sealed topic (`verification_refuted`)!
    const goParanoid = await submitAndOutcome(session, [{ topic: '$admission', input: { action: 'setMode', mode: 'paranoid' } }])
    expect(goParanoid?.outcome).toBe('accepted')
    expect(session.status.refutedBindings?.some(r => r.topic === 'shopping' && r.frozen)).toBe(true)
    const writeParanoid = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'butter' } }])
    expect(writeParanoid?.outcome).toBe('rejected')
    expect(writeParanoid?.rejectionCode).toBe('verification_refuted')

    // 10. Declaring `fault` (with settled challenge id!) pardons the refutation and AUTOMATICALLY unfreezes the topic!
    const faultWithChallenge = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'fault', fn: v1.engineRef, challenges: [chId], notes: 'engine bug fixed' },
    }])
    expect(faultWithChallenge?.outcome).toBe('accepted')
    expect(session.status.refutedBindings).toBeUndefined()
    const writeAfterFault = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'butter' } }])
    expect(writeAfterFault?.outcome).toBe('accepted')

    // 11. Ratchet monotonically to constitutional `governance: 'sealed'` + `onRefuted: 'freeze'` and verify weakening is rejected!
    const sealConstitutional = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'shopping',
        specId: 'core-props',
        kind: 'prop-suite',
        specRef: pkg1.ref,
        engineRef: v1.engineRef,
        obligations: ['determinism', 'json_safety', 'no_crash_on_fuzz'],
        requireVerifiable: true,
        governance: 'sealed',
        onRefuted: 'freeze',
        verifierKeys: [verifierA.identity.publicKey, verifierB.identity.publicKey],
        threshold: 1,
        attestations: [claimV1 as unknown as JsonValue],
      },
    }])
    expect(sealConstitutional?.outcome).toBe('accepted')

    // Attempt to weaken `governance: 'sealed'` back to `'builders'` -> rejected!
    const weakenGov = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'shopping',
        specId: 'core-props',
        kind: 'prop-suite',
        specRef: pkg1.ref,
        engineRef: v1.engineRef,
        obligations: ['determinism', 'json_safety', 'no_crash_on_fuzz'],
        requireVerifiable: true,
        governance: 'builders',
        onRefuted: 'freeze',
      },
    }])
    expect(weakenGov?.outcome).toBe('rejected')
    expect(weakenGov?.rejectionCode).toBe('seal_cannot_weaken')
  })

  it('enforces scope monotonicity, scope verification (seal:spec_scope_unmet), and cross-signer refutation blocks (seal:spec_claim_refuted)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierC = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg1 = await putPackageDag(cas, {
      name: 'shopping-v1',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const pkg2 = await putPackageDag(cas, {
      name: 'shopping-v2',
      files: { 'index.js': utf8(SHOPPING_V2) },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const suitePkg = await putPackageDag(cas, {
      name: 'shopping-suite',
      files: { 'index.js': utf8('export function invariant(state) { return !state || Array.isArray(state.items); }\n') },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const log = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: verifierA.identity.publicKey, writer: true, reader: true },
        { publicKey: verifierB.identity.publicKey, writer: true, reader: true },
        { publicKey: verifierC.identity.publicKey, writer: true, reader: true },
      ],
      privateLog: false,
      builders: {
        builders: [verifierA.identity.publicKey, verifierB.identity.publicKey, verifierC.identity.publicKey],
      },
      topics: {
        shopping: { module: pkg1.ref, closedImports: true, initialState: { items: [] } },
      },
    })
    const pkgNodes = await cas.collectSubgraph([pkg1.hash, pkg2.hash, suitePkg.hash])
    const session = await createApplicationSession({
      device: admin,
      genesis: log.genesisBytes,
      casNodes: [...log.casNodes, ...pkgNodes],
    })
    closes.push(() => session.close())

    const curReducers = (await session.readView()).topic('$reducers')
    const binding1 = effectiveBindingIdentity(curReducers, 'shopping')
    const nextReducers = {
      ...(curReducers as Record<string, JsonValue>),
      topics: {
        ...((curReducers as { topics: Record<string, JsonValue> }).topics),
        shopping: { module: pkg2.ref, closedImports: true },
      },
    }
    const binding2 = effectiveBindingIdentity(nextReducers, 'shopping')

    // Run verifier with only 5 runsPerSeed
    const weakV1 = await verifyReducerPackage({
      cas,
      targetRef: pkg1.ref,
      suiteRef: suitePkg.ref,
      bindingIdentity: binding1,
      seeds: [1, 2],
      runsPerSeed: 5,
      maxSteps: 10,
      partition: 'public',
    })
    // Run verifier with 15 runsPerSeed
    const strongV1 = await verifyReducerPackage({
      cas,
      targetRef: pkg1.ref,
      suiteRef: suitePkg.ref,
      bindingIdentity: binding1,
      seeds: [1, 2],
      runsPerSeed: 15,
      maxSteps: 10,
      partition: 'public',
    })
    const strongV2 = await verifyReducerPackage({
      cas,
      targetRef: pkg2.ref,
      suiteRef: suitePkg.ref,
      bindingIdentity: binding2,
      seeds: [1, 2],
      runsPerSeed: 15,
      maxSteps: 10,
      partition: 'public',
    })
    const verifyNodes = await cas.collectSubgraph([
      parseCasRef(weakV1.drvRef),
      parseCasRef(weakV1.outputRef),
      parseCasRef(strongV1.drvRef),
      parseCasRef(strongV1.outputRef),
      parseCasRef(strongV2.drvRef),
      parseCasRef(strongV2.outputRef),
    ])
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: verifyNodes })

    const weakClaim1 = await signClaim({ kind: 'verify', drvRef: weakV1.drvRef, outputRef: weakV1.outputRef, runtime: 'v1' }, verifierA.identity.publicKey, verifierA.identity.privateKey)
    const strongClaim1 = await signClaim({ kind: 'verify', drvRef: strongV1.drvRef, outputRef: strongV1.outputRef, runtime: 'v1' }, verifierA.identity.publicKey, verifierA.identity.privateKey)

    // 1. Installing a seal requiring runsPerSeed: 15 rejects a claim that only ran runsPerSeed: 5 (`seal:spec_scope_unmet`)
    const badScopeSeal = await submitAndOutcome(session, [
      {
        topic: '$reducers',
        input: {
          topics: {
            shopping: {
              module: pkg1.ref,
              closedImports: true,
              verifications: {
                scoped: { drvRef: weakV1.drvRef, outputRef: weakV1.outputRef },
              },
            },
          },
        },
      },
      {
        topic: '$seals',
        input: {
          action: 'sealSpec',
          topic: 'shopping',
          specId: 'scoped',
          kind: 'prop-suite',
          specRef: suitePkg.ref,
          engineRef: strongV1.engineRef,
          obligations: ['determinism'],
          scope: { seeds: [1, 2], runsPerSeed: 15, maxSteps: 10 },
          attestations: [weakClaim1 as unknown as JsonValue],
        },
      },
    ])
    expect(badScopeSeal?.outcome).toBe('rejected')
    expect(badScopeSeal?.rejectionCode).toBe('seal:spec_scope_unmet')

    // 2. Installing with strongClaim1 succeeds
    const okScopeSeal = await submitAndOutcome(session, [
      {
        topic: '$reducers',
        input: {
          topics: {
            shopping: {
              module: pkg1.ref,
              closedImports: true,
              verifications: {
                scoped: { drvRef: strongV1.drvRef, outputRef: strongV1.outputRef },
              },
            },
          },
        },
      },
      {
        topic: '$seals',
        input: {
          action: 'sealSpec',
          topic: 'shopping',
          specId: 'scoped',
          kind: 'prop-suite',
          specRef: suitePkg.ref,
          engineRef: strongV1.engineRef,
          obligations: ['determinism'],
          scope: { seeds: [1, 2], runsPerSeed: 15, maxSteps: 10 },
          attestations: [strongClaim1 as unknown as JsonValue],
        },
      },
    ])
    expect(okScopeSeal?.outcome).toBe('accepted')

    // 3. Trying to weaken `scope.runsPerSeed` from 15 -> 5 is rejected (`seal_cannot_weaken`)
    const weakenScope = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'shopping',
        specId: 'scoped',
        kind: 'prop-suite',
        specRef: suitePkg.ref,
        engineRef: strongV1.engineRef,
        obligations: ['determinism'],
        scope: { seeds: [1, 2], runsPerSeed: 5, maxSteps: 10 },
      },
    }])
    expect(weakenScope?.outcome).toBe('rejected')
    expect(weakenScope?.rejectionCode).toBe('seal_cannot_weaken')

    // 4. Refute (strongV2.drvRef, strongV2.outputRef) when verifierA submits it, then verify verifierB CANNOT reuse the same refuted (drvRef, outputRef)!
    const claimV2ByA = await signClaim({ kind: 'verify', drvRef: strongV2.drvRef, outputRef: strongV2.outputRef, runtime: 'v1' }, verifierA.identity.publicKey, verifierA.identity.privateKey)
    const chInput = createDerivationChallenge(claimV2ByA, pkg1.ref, admin.identity.publicKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: chInput as unknown as JsonValue }]))?.outcome).toBe('accepted')
    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!
    const voteB = await signClaim({ kind: 'verify', drvRef: strongV2.drvRef, outputRef: pkg1.ref, runtime: 'v1' }, verifierB.identity.publicKey, verifierB.identity.privateKey)
    const voteC = await signClaim({ kind: 'verify', drvRef: strongV2.drvRef, outputRef: pkg1.ref, runtime: 'v1' }, verifierC.identity.publicKey, verifierC.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [voteB as unknown as JsonValue, voteC as unknown as JsonValue] } }]))?.outcome).toBe('accepted')

    // Now verifierB (NOT verifierA!) signs the exact same refuted (strongV2.drvRef, strongV2.outputRef) -> MUST be rejected!
    const claimV2ByB = await signClaim({ kind: 'verify', drvRef: strongV2.drvRef, outputRef: strongV2.outputRef, runtime: 'v1' }, verifierB.identity.publicKey, verifierB.identity.privateKey)
    const upgradeRefuted = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: pkg2.ref,
            closedImports: true,
            verifications: {
              scoped: { drvRef: strongV2.drvRef, outputRef: strongV2.outputRef },
            },
          },
        },
        attestations: [claimV2ByB as unknown as JsonValue],
      },
    }])
    expect(upgradeRefuted?.outcome).toBe('rejected')
    expect(upgradeRefuted?.rejectionCode).toBe('seal:spec_claim_refuted')
  })

  it('closes P0/P1 seal & sandbox security regressions (verifications removal, forged prop harness, reopen stays frozen, closedImports VM image + nested query)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierC = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifierD = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const pkg1 = await putPackageDag(cas, {
      name: 'shopping-v1',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const suitePkg = await putPackageDag(cas, {
      name: 'shopping-suite',
      files: { 'index.js': utf8('export function invariant(state) { return !state || Array.isArray(state.items); }\n') },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    // Forged harness package that returns a fake passing VerifyResultNode without running the real engine!
    const fakeHarnessPkg = await putPackageDag(cas, {
      name: 'forged-harness',
      files: { 'index.js': utf8('export default { derive() { return { ok: true }; } };\n') },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    // Package importing ambient helper (used to test warm-vs-cold VM image cache & nested ctx.query closedImports!)
    const ambientPkg = await putPackageDag(cas, {
      name: 'ambient-reader',
      files: { 'index.js': utf8('import h from "ambient/helper"; export default { reduce(s) { return { ok: true, state: h(s) }; }, query(s) { return h(s); } };') },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const callerPkg = await putPackageDag(cas, {
      name: 'nested-caller',
      files: { 'index.js': utf8('export default { reduce(s, tx, ctx) { const v = ctx.query("closedTopic", null); return { ok: true, state: v }; } };') },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const created = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: verifierA.identity.publicKey, writer: true, reader: true },
        { publicKey: verifierB.identity.publicKey, writer: true, reader: true },
        { publicKey: verifierC.identity.publicKey, writer: true, reader: true },
        { publicKey: verifierD.identity.publicKey, writer: true, reader: true },
      ],
      privateLog: false,
      builders: {
        builders: [verifierA.identity.publicKey, verifierB.identity.publicKey, verifierC.identity.publicKey, verifierD.identity.publicKey],
      },
      imports: { 'ambient/helper': 'export default function h(s) { return (typeof s === "number" ? s : 0) + 1; }' },
      topics: {
        shopping: { module: pkg1.ref, closedImports: true, initialState: { items: [] } },
        openTopic: { module: ambientPkg.ref, closedImports: false, initialState: 0 },
        closedTopic: { module: ambientPkg.ref, closedImports: true, initialState: 0 },
        callerTopic: { module: callerPkg.ref, initialState: 0 },
      },
    })
    const nodes = await cas.collectSubgraph([pkg1.hash, suitePkg.hash, fakeHarnessPkg.hash, ambientPkg.hash, callerPkg.hash])
    const session = await createApplicationSession({
      device: admin,
      genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...nodes],
    })
    closes.push(() => session.close())

    // Regression 1 (P0 #3): warm openTopic populates VM image cache; closedTopic with same module MUST NOT reuse open image!
    const openWrite = await submitAndOutcome(session, [{ topic: 'openTopic', input: {} }])
    expect(openWrite?.outcome).toBe('accepted')
    const closedWrite = await submitAndOutcome(session, [{ topic: 'closedTopic', input: {} }])
    expect(closedWrite?.outcome).toBe('rejected')
    // And nested ctx.query('closedTopic') from callerTopic MUST ALSO enforce closedTopic's closedImports!
    const nestedCall = await submitAndOutcome(session, [{ topic: 'callerTopic', input: {} }])
    expect(nestedCall?.outcome).toBe('rejected')

    const curReducers = (await session.readView()).topic('$reducers')
    const binding1 = effectiveBindingIdentity(curReducers, 'shopping')
    const realV1 = await verifyReducerPackage({
      cas,
      targetRef: pkg1.ref,
      suiteRef: suitePkg.ref,
      bindingIdentity: binding1,
      seeds: [1],
      runsPerSeed: 4,
      maxSteps: 4,
      partition: 'public',
    })
    // Build a spoofed derivation with fakeHarnessPkg.ref pointing to realV1.outputRef!
    const spoofedDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'quickjs-inline',
      fn: fakeHarnessPkg.ref,
      inputs: [{ name: 'target', ref: pkg1.ref }, { name: 'suite', ref: suitePkg.ref }],
      params: { bindingIdentity: binding1, exportName: 'default' },
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000 },
      verifiable: true,
    }, 'public')
    const spoofedClaim = await signClaim({ kind: 'verify', drvRef: spoofedDrv.ref, outputRef: realV1.outputRef, runtime: 'v1' }, verifierA.identity.publicKey, verifierA.identity.privateKey)
    const realClaim = await signClaim({ kind: 'verify', drvRef: realV1.drvRef, outputRef: realV1.outputRef, runtime: 'v1' }, verifierA.identity.publicKey, verifierA.identity.privateKey)

    const vNodes = await cas.collectSubgraph([realV1.drvHash, realV1.outputHash, spoofedDrv.hash])
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: vNodes })

    // Regression 2 (P0 #4): Spoofed prop-suite harness MUST be rejected (`seal:spec_engine_mismatch`)!
    const spoofedSeal = await submitAndOutcome(session, [
      {
        topic: '$reducers',
        input: { topics: { shopping: { module: pkg1.ref, closedImports: true, verifications: { core: { drvRef: spoofedDrv.ref, outputRef: realV1.outputRef } } } } },
      },
      {
        topic: '$seals',
        input: {
          action: 'sealSpec',
          topic: 'shopping',
          specId: 'core',
          kind: 'prop-suite',
          specRef: suitePkg.ref,
          engineRef: realV1.engineRef,
          obligations: ['determinism'],
          onRefuted: 'freeze',
          attestations: [spoofedClaim as unknown as JsonValue],
        },
      },
    ])
    expect(spoofedSeal?.outcome).toBe('rejected')
    expect(spoofedSeal?.rejectionCode).toBe('seal:spec_engine_mismatch')

    // Install valid freeze seal
    const installFreezeSeal = await submitAndOutcome(session, [
      {
        topic: '$reducers',
        input: { topics: { shopping: { module: pkg1.ref, closedImports: true, verifications: { core: { drvRef: realV1.drvRef, outputRef: realV1.outputRef } } } } },
      },
      {
        topic: '$seals',
        input: {
          action: 'sealSpec',
          topic: 'shopping',
          specId: 'core',
          kind: 'prop-suite',
          specRef: suitePkg.ref,
          engineRef: realV1.engineRef,
          obligations: ['determinism'],
          onRefuted: 'freeze',
          attestations: [realClaim as unknown as JsonValue],
        },
      },
    ])
    expect(installFreezeSeal?.outcome).toBe('accepted')

    // Regression 3 (P0 #2): Removing `verifications` on a sealed topic without changing `module` MUST be rejected!
    const stripVerifications = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: { topics: { shopping: { module: pkg1.ref, closedImports: true } } },
    }])
    expect(stripVerifications?.outcome).toBe('rejected')
    expect(stripVerifications?.rejectionCode).toBe('seal:spec_verification_missing')

    // Regression 4 (P1 #5): Refute realClaim -> topic freezes -> `reopen` MUST KEEP topic frozen until overturned to `claim-upheld`!
    const fakeAlt = casRef('e'.repeat(64))
    const chInput = createDerivationChallenge(realClaim, fakeAlt, admin.identity.publicKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: chInput as unknown as JsonValue }]))?.outcome).toBe('accepted')
    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!
    const voteB = await signClaim({ kind: 'verify', drvRef: realV1.drvRef, outputRef: fakeAlt, runtime: 'v1' }, verifierB.identity.publicKey, verifierB.identity.privateKey)
    const voteC = await signClaim({ kind: 'verify', drvRef: realV1.drvRef, outputRef: fakeAlt, runtime: 'v1' }, verifierC.identity.publicKey, verifierC.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [voteB as unknown as JsonValue, voteC as unknown as JsonValue] } }]))?.outcome).toBe('accepted')

    // Topic is frozen!
    const frozenWrite1 = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(frozenWrite1?.outcome).toBe('rejected')
    expect(frozenWrite1?.rejectionCode).toBe('verification_refuted')

    // Reopen with ONLY 1 fresh vote (still 'open', NOT yet overturned!) -> MUST STAY FROZEN!
    const voteDUp = await signClaim({ kind: 'verify', drvRef: realV1.drvRef, outputRef: realV1.outputRef, runtime: 'v2' }, verifierD.identity.publicKey, verifierD.identity.privateKey)
    const reopenOp = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'reopen', challenge: chId, claims: [voteDUp as unknown as JsonValue] },
    }])
    expect(reopenOp?.outcome).toBe('accepted')
    const frozenDuringReopen = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(frozenDuringReopen?.outcome).toBe('rejected')
    expect(frozenDuringReopen?.rejectionCode).toBe('verification_refuted')

    // Once a 2nd vote overturns the reopened challenge to `claim-upheld`, writes resume!
    const voteBUp = await signClaim({ kind: 'verify', drvRef: realV1.drvRef, outputRef: realV1.outputRef, runtime: 'v2' }, verifierB.identity.publicKey, verifierB.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [voteBUp as unknown as JsonValue] } }]))?.outcome).toBe('accepted')
    const unfrozenWrite = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(unfrozenWrite?.outcome).toBe('accepted')
  })

  it('fast-check: typed TS reduceMonotonicSealsCore matches QuickJS chronolog/seals 1-to-1 and preserves checkSealsMonotonicity', async () => {
    const casA = `cas:sha256-${'a'.repeat(64)}`
    const casB = `cas:sha256-${'b'.repeat(64)}`
    const casC = `cas:sha256-${'c'.repeat(64)}`
    const key1 = '1'.repeat(64)
    const key2 = '2'.repeat(64)

    const payloadArb: fc.Arbitrary<JsonValue> = fc.oneof(
      fc.record({ action: fc.constant('sealReducer'), topic: fc.constantFrom('orders', 'ledger', '') }),
      fc.record({
        action: fc.constant('sealPath'),
        topic: fc.constantFrom('orders', 'ledger'),
        path: fc.constantFrom('config', 'a.b', '*', '__proto__'),
        mode: fc.constantFrom('frozen', 'append-only', 'bogus'),
        allowMutableReducer: fc.boolean(),
      }),
      fc.record({
        action: fc.constant('sealSpec'),
        topic: fc.constantFrom('orders', 'ledger'),
        specId: fc.constantFrom('core', 'extra'),
        kind: fc.constantFrom('prop-suite', 'tla-check', 'tla-trace', 'lean-cert'),
        specRef: fc.constantFrom(casA, casB),
        engineRef: fc.constantFrom(casB, casC),
        obligations: fc.subarray(['determinism', 'json_safety', 'no_crash'], { minLength: 0 }),
        requireVerifiable: fc.boolean(),
        governance: fc.constantFrom('builders', 'sealed'),
        onRefuted: fc.constantFrom('advisory', 'freeze'),
        verifierKeys: fc.constantFrom<JsonValue>([key1], [key1, key2], []),
        threshold: fc.constantFrom(1, 2, 3),
        scope: fc.record({
          runsPerSeed: fc.constantFrom(5, 10, 20),
          seeds: fc.subarray([1, 2, 3], { minLength: 1 }),
        }),
      }),
    )

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sealsHash = await cas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/seals']!), [], 'public')
    const stubAdmHash = await cas.put(utf8(`export default { query(state, input) { return input && input.kind === 'can' && input.capability === 'administrator' ? Boolean(state && state.isAdmin) : false; } };`), [], 'public')
    const imports = {
      'chronolog/seals': `cas:sha256-${sealsHash}`,
      'test/adm': `cas:sha256-${stubAdmHash}`,
    }
    const topicBindings = {
      $admission: { module: 'test/adm' },
      $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
    }
    const sandbox = new QuickJsSandbox({ nativeJets: 'off' })
    try {
      await fc.assert(
        fc.asyncProperty(
          fc.array(fc.record({ isAdmin: fc.boolean(), faultedB: fc.boolean(), payload: payloadArb }), { minLength: 1, maxLength: 8 }),
          async steps => {
            let state: JsonValue = { reducers: {}, paths: {} }
            for (const step of steps) {
              const builders: JsonValue = step.faultedB
                ? { faults: { [casB]: { challenges: ['ch1'] } } }
                : { faults: {} }
              const tsRes = reduceMonotonicSealsCore(state, step.payload, { isAdmin: step.isAdmin, builders })
              const qjsInv = await sandbox.invoke({
                imports,
                builtins: {},
                topicBindings,
                moduleSpecifier: 'chronolog/seals',
                exportName: 'monotonicSeals',
                method: 'reduce',
                logId: '0'.repeat(64),
                state,
                payload: step.payload,
                tx: {
                  opId: '0'.repeat(64),
                  author: key1,
                  authorTimestampMs: 1000,
                  operationId: 'op-1',
                  visibility: 'public',
                },
                executionState: null,
                publicOnly: true,
                topics: {
                  $admission: { isAdmin: step.isAdmin },
                  $builders: builders,
                  $seals: state,
                },
                cas,
                casPartition: 'public',
                readOnly: false,
                maxMemoryBytes: 8 * 1024 * 1024,
                maxFuel: 200_000,
              })
              if (!qjsInv.ok) throw new Error(`QJS_INV_FAILED:${qjsInv.code}`)
              const qjsRes = qjsInv.value as { ok?: boolean; state?: JsonValue; code?: string }
              expect(qjsRes.ok).toBe(tsRes.ok)
              if (tsRes.ok) {
                expect(canonicalJson(qjsRes.state ?? null)).toBe(canonicalJson(tsRes.state))
                const mono = checkSealsMonotonicity(state, tsRes.state, builders)
                expect(mono.ok).toBe(true)
                state = tsRes.state
              } else {
                expect(qjsRes.code).toBe(tsRes.code)
              }
            }
          },
        ),
        { seed: 20261130, numRuns: 40 },
      )
    } finally {
      sandbox.dispose()
    }
  }, 30_000)

  it('rejects prop-suite evidence whose drv.params.config differs from deployed binding.config (seal:spec_config_mismatch)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifier = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const cfgPkg = await putPackageDag(cas, {
      name: 'cfg-bounded',
      files: {
        'index.js': utf8(`
export default {
  reduce(state, tx, ctx) {
    const cur = typeof state === 'number' ? state : 0;
    const limit = typeof ctx.config?.limit === 'number' ? ctx.config.limit : 0;
    const d = typeof tx.payload?.delta === 'number' ? tx.payload.delta : 0;
    if (cur + d > limit) return { ok: false, code: 'over_limit' };
    return { ok: true, state: cur + d };
  }
};
`),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const log = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [{ publicKey: verifier.identity.publicKey, writer: true, reader: true }],
      privateLog: false,
      builders: { builders: [verifier.identity.publicKey] },
      topics: {
        vault: { module: cfgPkg.ref, closedImports: true, config: { limit: 1000 }, initialState: 0 },
      },
    })
    const session = await createApplicationSession({
      device: admin,
      genesis: log.genesisBytes,
      casNodes: [...log.casNodes, ...(await cas.collectSubgraph([cfgPkg.hash]))],
    })
    closes.push(() => session.close())

    const bindingId = effectiveBindingIdentity((await session.readView()).topic('$reducers'), 'vault')
    // Run verification under a DIFFERENT config `{ limit: 0 }` while stamping the deployed bindingIdentity!
    const wrongCfg = await verifyReducerPackage({
      cas,
      targetRef: cfgPkg.ref,
      bindingIdentity: bindingId,
      config: { limit: 0 },
      seeds: [1],
      runsPerSeed: 4,
      maxSteps: 4,
    })
    const rightCfg = await verifyReducerPackage({
      cas,
      targetRef: cfgPkg.ref,
      bindingIdentity: bindingId,
      config: { limit: 1000 },
      seeds: [1],
      runsPerSeed: 4,
      maxSteps: 4,
    })
    await session.mergeFacts({
      publicOps: [],
      encryptedEnvelopes: [],
      evidence: [],
      retentions: [],
      casNodes: await cas.collectSubgraph([wrongCfg.drvHash, wrongCfg.outputHash, rightCfg.drvHash, rightCfg.outputHash]),
    })
    const wrongClaim = await signClaim({ kind: 'verify', drvRef: wrongCfg.drvRef, outputRef: wrongCfg.outputRef, runtime: 'v1' }, verifier.identity.publicKey, verifier.identity.privateKey)
    const rightClaim = await signClaim({ kind: 'verify', drvRef: rightCfg.drvRef, outputRef: rightCfg.outputRef, runtime: 'v1' }, verifier.identity.publicKey, verifier.identity.privateKey)

    const bad = await submitAndOutcome(session, [
      { topic: '$reducers', input: { topics: { vault: { module: cfgPkg.ref, closedImports: true, config: { limit: 1000 }, verifications: { core: { drvRef: wrongCfg.drvRef, outputRef: wrongCfg.outputRef } } } } } },
      { topic: '$seals', input: { action: 'sealSpec', topic: 'vault', specId: 'core', kind: 'prop-suite', specRef: cfgPkg.ref, engineRef: wrongCfg.engineRef, obligations: ['determinism'], attestations: [wrongClaim as unknown as JsonValue] } },
    ])
    expect(bad.outcome).toBe('rejected')
    expect(bad.rejectionCode).toBe('seal:spec_config_mismatch')

    const good = await submitAndOutcome(session, [
      { topic: '$reducers', input: { topics: { vault: { module: cfgPkg.ref, closedImports: true, config: { limit: 1000 }, verifications: { core: { drvRef: rightCfg.drvRef, outputRef: rightCfg.outputRef } } } } } },
      { topic: '$seals', input: { action: 'sealSpec', topic: 'vault', specId: 'core', kind: 'prop-suite', specRef: cfgPkg.ref, engineRef: rightCfg.engineRef, obligations: ['determinism'], attestations: [rightClaim as unknown as JsonValue] } },
    ])
    expect(good.outcome).toBe('accepted')
  })

  it('prevents mutable $builders quorum reversals or unrelated fault declarations from clearing a pinned-verifier freeze on governance: sealed', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const pin1 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const pin2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const mut1 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const mut2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg = await putPackageDag(cas, {
      name: 'sealed-shop',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const log = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: pin1.identity.publicKey, writer: true, reader: true },
        { publicKey: pin2.identity.publicKey, writer: true, reader: true },
        { publicKey: mut1.identity.publicKey, writer: true, reader: true },
        { publicKey: mut2.identity.publicKey, writer: true, reader: true },
      ],
      privateLog: false,
      builders: {
        builders: [pin1.identity.publicKey, pin2.identity.publicKey, mut1.identity.publicKey, mut2.identity.publicKey],
      },
      topics: { shopping: { module: pkg.ref, closedImports: true, initialState: { items: [] } } },
    })
    const session = await createApplicationSession({
      device: admin,
      genesis: log.genesisBytes,
      casNodes: [...log.casNodes, ...(await cas.collectSubgraph([pkg.hash]))],
    })
    closes.push(() => session.close())

    const bindingId = effectiveBindingIdentity((await session.readView()).topic('$reducers'), 'shopping')
    const verified = await verifyReducerPackage({ cas, targetRef: pkg.ref, bindingIdentity: bindingId, seeds: [1], runsPerSeed: 4, maxSteps: 4 })
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: await cas.collectSubgraph([verified.drvHash, verified.outputHash]) })

    // Claim signed by mut1, accepted by pinned verifiers [pin1, pin2] with threshold: 2
    const claimPin1 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v1' }, pin1.identity.publicKey, pin1.identity.privateKey)
    const claimPin2 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v1' }, pin2.identity.publicKey, pin2.identity.privateKey)
    const claimMut1 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v1' }, mut1.identity.publicKey, mut1.identity.privateKey)

    const sealed = await submitAndOutcome(session, [
      { topic: '$reducers', input: { topics: { shopping: { module: pkg.ref, closedImports: true, verifications: { core: { drvRef: verified.drvRef, outputRef: verified.outputRef } } } } } },
      {
        topic: '$seals',
        input: {
          action: 'sealSpec',
          topic: 'shopping',
          specId: 'core',
          kind: 'prop-suite',
          specRef: pkg.ref,
          engineRef: verified.engineRef,
          obligations: ['determinism'],
          governance: 'sealed',
          onRefuted: 'freeze',
          verifierKeys: [pin1.identity.publicKey, pin2.identity.publicKey],
          threshold: 2,
          attestations: [claimPin1 as unknown as JsonValue, claimPin2 as unknown as JsonValue],
        },
      },
    ])
    expect(sealed.outcome).toBe('accepted')

    // 1. Pinned verifiers [pin1, pin2] refute claimMut1 -> topic freezes!
    const alt = casRef('8'.repeat(64))
    const openCh = await submitAndOutcome(session, [{ topic: '$builders', input: createDerivationChallenge(claimMut1, alt, admin.identity.publicKey) as unknown as JsonValue }])
    expect(openCh.outcome).toBe('accepted')
    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!
    const refPin1 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: alt, runtime: 'v1' }, pin1.identity.publicKey, pin1.identity.privateKey)
    const refPin2 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: alt, runtime: 'v1' }, pin2.identity.publicKey, pin2.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [refPin1 as unknown as JsonValue, refPin2 as unknown as JsonValue] } }])).outcome).toBe('accepted')

    const blocked1 = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(blocked1.outcome).toBe('rejected')
    expect(blocked1.rejectionCode).toBe('verification_refuted')

    // 2. Admin tries to clear the challenge by declaring `fault` on an UNRELATED engine hash -> REJECTED (`fault_engine_mismatch`)!
    const badFault = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'fault', fn: casRef('e'.repeat(64)), challenges: [chId], notes: 'unrelated engine' },
    }])
    expect(badFault.outcome).toBe('rejected')
    expect(badFault.rejectionCode).toBe('fault_engine_mismatch')

    // 3. Mutable $builders verifiers (NOT in pinned verifierKeys!) reopen and uphold the claim ->
    //    $builders settles as `claim-upheld`, yet the pinned-verifier freeze MUST STAY IN FORCE!
    const mut3 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'addBuilder', publicKey: mut3.identity.publicKey } }])).outcome).toBe('accepted')
    const upMut2 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v2' }, mut2.identity.publicKey, mut2.identity.privateKey)
    const upMut3 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v2' }, mut3.identity.publicKey, mut3.identity.privateKey)
    const reopened = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'reopen', challenge: chId, claims: [upMut2 as unknown as JsonValue, upMut3 as unknown as JsonValue] },
    }])
    expect(reopened.outcome).toBe('accepted')
    expect(((await session.readView()).topic('$builders') as { challenges: Record<string, { status: string }> }).challenges[chId]!.status).toBe('claim-upheld')

    const stillBlocked = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'eggs' } }])
    expect(stillBlocked.outcome).toBe('rejected')
    expect(stillBlocked.rejectionCode).toBe('verification_refuted')

    // 4. Only when PINNED verifiers [pin1, pin2] themselves uphold in a reopened round does the freeze lift!
    //    (Note: round 2 sanctioned pin1/pin2 as disagreeing voters, so pardon them first.)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'pardon', signer: pin1.identity.publicKey } }])).outcome).toBe('accepted')
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'pardon', signer: pin2.identity.publicKey } }])).outcome).toBe('accepted')
    const upPin1 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v3' }, pin1.identity.publicKey, pin1.identity.privateKey)
    const upPin2 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v3' }, pin2.identity.publicKey, pin2.identity.privateKey)
    expect((await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'reopen', challenge: chId, claims: [upPin1 as unknown as JsonValue, upPin2 as unknown as JsonValue] },
    }])).outcome).toBe('accepted')

    const unblocked = await submitAndOutcome(session, [{ topic: 'shopping', input: { action: 'add', item: 'bread' } }])
    expect(unblocked.outcome).toBe('accepted')
  })

  it('closedImports parity: native jets never bypass closedImports, and transitive package chronolog/* deps replay self-contained', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // 1. Standard module `chronolog/groups` imports `chronolog/keybox` via ambient imports AND has a
    //    native jet; when invoked by raw hash with `closedImports: true`, BOTH nativeJets:'on' and
    //    nativeJets:'off' MUST reject identically (jets must NOT bypass closedImports)!
    const groupsHash = await cas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/groups']!), [], 'public')
    const keyboxHash = await cas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/keybox']!), [], 'public')
    const baseInv = {
      imports: { 'chronolog/groups': `cas:sha256-${groupsHash}`, 'chronolog/keybox': `cas:sha256-${keyboxHash}` },
      builtins: { 'chronolog:cas': 'cas@1' },
      moduleSpecifier: `cas:sha256-${groupsHash}`,
      exportName: 'keyGroups',
      closedImports: true,
      method: 'query' as const,
      logId: '0'.repeat(64),
      state: { groups: {} },
      payload: null,
      executionState: null,
      publicOnly: true,
      topics: {},
      cas,
      casPartition: 'public' as const,
      readOnly: true,
      maxMemoryBytes: 8 * 1024 * 1024,
      maxFuel: 100_000,
    }
    const sbJetsOn = new QuickJsSandbox({ nativeJets: 'on' })
    const sbJetsOff = new QuickJsSandbox({ nativeJets: 'off' })
    try {
      const rOn = await sbJetsOn.invoke(baseInv)
      const rOff = await sbJetsOff.invoke(baseInv)
      expect(rOn.ok).toBe(false)
      expect(rOff.ok).toBe(false)
      if (!rOn.ok && !rOff.ok) expect(rOn.code).toBe(rOff.code)
    } finally {
      sbJetsOn.dispose()
      sbJetsOff.dispose()
    }

    // 2. Transitive package dependency importing `chronolog/reducer` replays deterministically in a
    //    brand-new empty CAS populated ONLY from `collectSubgraph([verified.drvHash, verified.outputHash])`!
    const helperPkg = await putPackageDag(cas, {
      name: 'helper-using-std',
      files: {
        'index.js': utf8(`
import { defineReducer } from 'chronolog/reducer';
export function makeCounter() {
  return defineReducer({
    initialState: 0,
    actions: {
      inc(state, payload) {
        const d = typeof payload?.d === 'number' ? Math.trunc(payload.d) : 1;
        return { ok: true, state: (typeof state === 'number' ? state : 0) + d };
      },
    },
  });
}
`),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const appPkg = await putPackageDag(cas, {
      name: 'app-using-helper',
      files: {
        'index.js': utf8(`import { makeCounter } from 'helper';\nexport default makeCounter();\n`),
      },
      exports: { '.': 'index.js' },
      dependencies: { helper: helperPkg.ref },
      builtins: [],
    })
    const verified = await verifyReducerPackage({
      cas,
      targetRef: appPkg.ref,
      seeds: [1],
      runsPerSeed: 4,
      maxSteps: 4,
    })
    expect(verified.result.verdict).toBe('passed-bounded')

    const freshCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sub = await cas.collectSubgraph([verified.drvHash, verified.outputHash])
    for (const n of sub) await freshCas.putRaw(n.hash, n.bytes, n.partition)

    const { createBytesStoreDerivationMemo, evaluateDerivation } = await import('@chronolog/materializer')
    const replaySb = new QuickJsSandbox()
    try {
      const replayed = await evaluateDerivation({
        drvRefOrHash: verified.drvRef,
        cas: freshCas,
        sandbox: replaySb,
      })
      expect(replayed.outputRef).toBe(verified.outputRef)

      // 3. Caller-supplied `options.imports` MUST NOT shadow pinned `chronolog/*` harness deps
      //    and MUST NOT populate the `drvHash`-keyed memo cache (#4)!
      const bogusHash = await freshCas.put(utf8('export function defineReducer() { throw new Error("POISONED"); }'), [], 'public')
      const memo = createBytesStoreDerivationMemo(new MemoryBytesStore())
      const withCallerImports = await evaluateDerivation({
        drvRefOrHash: verified.drvRef,
        cas: freshCas,
        sandbox: replaySb,
        memo,
        imports: { 'chronolog/reducer': `cas:sha256-${bogusHash}` },
      })
      expect(withCallerImports.outputRef).toBe(verified.outputRef)
      expect(await memo.get(verified.drvHash)).toBeNull()
    } finally {
      replaySb.dispose()
    }
  })

  it('derivationVerification: full automatically audits active topic verifications off the fast path and reports mismatches (#6)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg = await putPackageDag(cas, {
      name: 'audit-shop',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const verified = await verifyReducerPackage({ cas, targetRef: pkg.ref, seeds: [1], runsPerSeed: 4, maxSteps: 4 })
    const log = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      privateLog: false,
      topics: { shopping: { module: pkg.ref, closedImports: true, initialState: { items: [] } } },
    })
    const session = await createApplicationSession({
      device: admin,
      genesis: log.genesisBytes,
      derivationVerification: 'full',
      casNodes: [...log.casNodes, ...(await cas.collectSubgraph([pkg.hash, verified.drvHash, verified.outputHash]))],
    })
    closes.push(() => session.close())

    // Attach a bogus `outputRef` on an unsealed topic binding -> background `full` audit MUST detect mismatch!
    const fakeOutput = casRef('c'.repeat(64))
    expect((await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: pkg.ref,
            closedImports: true,
            verifications: { core: { drvRef: verified.drvRef, outputRef: fakeOutput } },
          },
        },
      },
    }])).outcome).toBe('accepted')

    await expect.poll(() => session.status.verificationAuditMismatches?.length ?? 0, { timeout: 5000 }).toBe(1)
    const mismatch = session.verificationAuditMismatches[0]!
    expect(mismatch.topic).toBe('shopping')
    expect(mismatch.specId).toBe('core')
    expect(mismatch.expectedOutputRef).toBe(fakeOutput)
    expect(mismatch.actualOutputRef).toBe(verified.outputRef)

    // 2. A WASI verification without a configured runner MUST be reported in `verificationAuditSkipped` (#4)!
    const wasiDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: casRef('d'.repeat(64)),
      inputs: [],
      params: {},
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1000 },
      verifiable: true,
    })
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: await cas.collectSubgraph([wasiDrv.hash]) })
    expect((await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: pkg.ref,
            closedImports: true,
            verifications: {
              core: { drvRef: verified.drvRef, outputRef: fakeOutput },
              wasi: { drvRef: wasiDrv.ref, outputRef: casRef('e'.repeat(64)) },
            },
          },
        },
      },
    }])).outcome).toBe('accepted')
    await expect.poll(() => session.status.verificationAuditSkipped?.some(s => s.specId === 'wasi' && s.reason === 'wasi_runner_missing') ?? false, { timeout: 5000 }).toBe(true)
  })

  it('rejects writes to unverified genesis spec seals (#1), accepts alias-bound sealed reducers (#6), and retries sampled-out audits after engine fault (#5)', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const verifier = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg = await putPackageDag(cas, {
      name: 'alias-shop',
      files: { 'index.js': utf8(SHOPPING_V1) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const verified0 = await verifyReducerPackage({ cas, targetRef: pkg.ref, seeds: [1], runsPerSeed: 4, maxSteps: 4 })

    // 1. Genesis declaring `$seals.specs.shopping` WITHOUT `verifications` on `$reducers.topics.shopping`
    //    MUST reject ordinary app writes BEFORE invoking the reducer (`seal:spec_verification_missing`)!
    const rawGenesis = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [{ publicKey: verifier.identity.publicKey, writer: true, reader: true }],
      privateLog: false,
      builders: { builders: [verifier.identity.publicKey] },
      bundle: { imports: { '@app/shop': pkg.ref }, casNodes: [] },
      topics: { shopping: { module: '@app/shop', initialState: { items: [] } } },
    })
    const patchedGenesis = {
      ...rawGenesis.genesis,
      initialTopics: {
        ...rawGenesis.genesis.initialTopics,
        $seals: {
          reducers: {},
          paths: {},
          specs: {
            shopping: {
              core: {
                kind: 'prop-suite',
                specRef: pkg.ref,
                engineRef: verified0.engineRef,
                obligations: ['determinism'],
                requireVerifiable: true,
                governance: 'builders',
                onRefuted: 'advisory',
              },
            },
          },
        },
      },
    }
    const { encodeLogGenesis } = await import('@chronolog/protocol')
    const genSession = await createApplicationSession({
      device: admin,
      genesis: encodeLogGenesis(patchedGenesis),
      casNodes: [...rawGenesis.casNodes, ...(await cas.collectSubgraph([pkg.hash, verified0.drvHash, verified0.outputHash]))],
    })
    closes.push(() => genSession.close())

    const blockedGenesisWrite = await submitAndOutcome(genSession, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(blockedGenesisWrite.outcome).toBe('rejected')
    expect(blockedGenesisWrite.rejectionCode).toBe('seal:spec_verification_missing')

    // 2. Alias-bound reducer (`module: '@app/shop'` resolving to `pkg.ref`) satisfies a `prop-suite` seal (#6)!
    const aliasBindingId = effectiveBindingIdentity((await genSession.readView()).topic('$reducers'), 'shopping')
    const verifiedAlias = await verifyReducerPackage({ cas, targetRef: pkg.ref, bindingIdentity: aliasBindingId, seeds: [1], runsPerSeed: 4, maxSteps: 4 })
    await genSession.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: await cas.collectSubgraph([verifiedAlias.drvHash, verifiedAlias.outputHash]) })
    const aliasClaim = await signClaim({ kind: 'verify', drvRef: verifiedAlias.drvRef, outputRef: verifiedAlias.outputRef, runtime: 'v1' }, verifier.identity.publicKey, verifier.identity.privateKey)
    const attachAlias = await submitAndOutcome(genSession, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: '@app/shop',
            verifications: { core: { drvRef: verifiedAlias.drvRef, outputRef: verifiedAlias.outputRef } },
          },
        },
        attestations: [aliasClaim as unknown as JsonValue],
      },
    }])
    expect(attachAlias.outcome).toBe('accepted')
    const allowedWrite = await submitAndOutcome(genSession, [{ topic: 'shopping', input: { action: 'add', item: 'milk' } }])
    expect(allowedWrite.outcome).toBe('accepted')

    // 3. `sample` mode with `sampleRate: 0` skips initially, then retries immediately once `$builders.faults[drv.fn]` lands (#5)!
    const sampleDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const sampleLog = await createLogGenesis({
      creator: { publicKey: sampleDev.identity.publicKey, administrator: true, writer: true, reader: true },
      privateLog: false,
      builders: { builders: [sampleDev.identity.publicKey] },
      topics: { shopping: { module: pkg.ref, closedImports: true, initialState: { items: [] } } },
    })
    const sampleSession = await createApplicationSession({
      device: sampleDev,
      genesis: sampleLog.genesisBytes,
      derivationVerification: { mode: 'sample', sampleRate: 0 },
      casNodes: [...sampleLog.casNodes, ...(await cas.collectSubgraph([pkg.hash, verified0.drvHash, verified0.outputHash]))],
    })
    closes.push(() => sampleSession.close())

    const fakeOut = casRef('f'.repeat(64))
    expect((await submitAndOutcome(sampleSession, [{
      topic: '$reducers',
      input: {
        topics: {
          shopping: {
            module: pkg.ref,
            closedImports: true,
            verifications: { core: { drvRef: verified0.drvRef, outputRef: fakeOut } },
          },
        },
      },
    }])).outcome).toBe('accepted')
    // Sample rate 0 -> not yet audited
    expect(await sampleSession.auditTopicVerifications({ respectMode: true, onlyUnseen: true })).toHaveLength(0)

    // Now declare fault on `drv.fn` -> sampled-out entry MUST NOT have been permanently skipped; audit catches mismatch!
    const { decodeDerivationNode } = await import('@chronolog/records')
    const drvNode = decodeDerivationNode((await cas.get(verified0.drvHash, 'public'))!.bytes)
    expect((await submitAndOutcome(sampleSession, [{
      topic: '$builders',
      input: { action: 'fault', fn: drvNode.fn, challenges: [], notes: 'force re-audit' },
    }])).outcome).toBe('accepted')
    await expect.poll(() => sampleSession.status.verificationAuditMismatches?.length ?? 0, { timeout: 5000 }).toBe(1)
  })
})
