import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createDerivationChallenge, signClaim, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { effectiveBindingIdentity } from '@chronolog/materializer'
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
})
