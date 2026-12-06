import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  checkRuntimeManifestCompatibility,
  compareSemver,
  DEFAULT_RUNTIME_MANIFEST,
  isValidSemver,
  MAX_PRIVATE_REDUCER_CAS_NODES,
  operationIdDigest,
  signClaim,
  signOperationCore,
  type JsonValue,
  type TopicUpdate,
} from '@chronolog/protocol'
import { computeCasHash, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  QuickJsSandbox,
  REPLAY_ENGINE_REF,
  TopicKernel,
} from '@chronolog/materializer'
import { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmissionMemberLike, type BranchReadPrincipal, type BranchStateLike } from '@chronolog/protocol'
import {
  createLogGenesis,
  createApplicationSession,
  createSigningIdentity,
  keyedMapEntries,
  keyedMapGet,
  openApplicationDevice,
  type KeyedMap,
} from '@chronolog/peer-session'
import { planPrivateReducerSync, planReducerSync, replayBlindHostControl } from '@chronolog/peer-session/kernel'
import type { KernelOperationInput } from '@chronolog/materializer'

async function signedKernelOp(options: {
  readonly logId: Uint8Array
  readonly author: Awaited<ReturnType<typeof createSigningIdentity>>
  readonly authorTimestampMs: bigint
  readonly operationId: string
  readonly visibility: 'public' | 'encrypted'
  readonly updates: readonly TopicUpdate[]
}): Promise<KernelOperationInput> {
  const core = {
    version: 1 as const,
    logId: options.logId,
    author: hexToBytes(options.author.publicKey),
    authorTimestampMs: options.authorTimestampMs,
    nonce: new Uint8Array(16),
    operationId: options.operationId,
    visibility: options.visibility,
    updates: options.updates,
  }
  const signed = await signOperationCore(core, options.author.privateKey)
  return { opId: operationIdDigest(signed.coreBytes), core }
}

const arbSemver = fc.record({
  major: fc.oneof(fc.integer({ min: 0, max: 20 }), fc.bigInt({ min: 2n ** 53n, max: 10n ** 20n })),
  minor: fc.integer({ min: 0, max: 20 }),
  patch: fc.integer({ min: 0, max: 20 }),
  pre: fc.option(
    fc.array(
      fc.oneof(
        fc.integer({ min: 0, max: 50 }).map(String),
        fc.bigInt({ min: 2n ** 53n, max: 10n ** 20n }).map(String),
        fc.constantFrom('alpha', 'beta', 'rc', 'dev'),
      ),
      { minLength: 1, maxLength: 2 },
    ).map(parts => parts.join('.')),
    { nil: undefined },
  ),
  build: fc.option(
    fc.constantFrom('g1234', 'build.1', 'linux.x64'),
    { nil: undefined },
  ),
}).map(({ major, minor, patch, pre, build }) =>
  `${major}.${minor}.${patch}${pre === undefined ? '' : `-${pre}`}${build === undefined ? '' : `+${build}`}`).filter(value => value.length <= 59)

describe('Layer 3 — Upgrade Primitives & Recent Invariant Properties (fast-check)', () => {
  it('SemVer 2.0.0 comparator satisfies strict weak order axioms and build-metadata invariance', () => {
    fc.assert(
      fc.property(arbSemver, arbSemver, arbSemver, (a, b, c) => {
        expect(isValidSemver(a)).toBe(true)
        // Reflexivity
        expect(compareSemver(a, a)).toBe(0)
        // Antisymmetry
        expect(compareSemver(a, b)).toBe(-compareSemver(b, a) || 0)
        // Transitivity
        const ab = compareSemver(a, b)
        const bc = compareSemver(b, c)
        if (ab <= 0 && bc <= 0) expect(compareSemver(a, c)).toBeLessThanOrEqual(0)
        if (ab >= 0 && bc >= 0) expect(compareSemver(a, c)).toBeGreaterThanOrEqual(0)
        // Build metadata never changes precedence
        const stripped = a.replace(/\+.*$/u, '')
        expect(compareSemver(a, `${stripped}+meta`)).toBe(0)
        // Any pre-release sorts strictly before its corresponding release
        const base = stripped.replace(/-.*$/u, '')
        if (stripped.includes('-')) expect(compareSemver(a, base)).toBe(-1)
      }),
      { numRuns: 200 },
    )
  })

  it('refuses the ambiguous pre-bridge runtime on both full and blind replicas', async () => {
    const admin = await createSigningIdentity()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const legacy = await createLogGenesis({
      creator: { publicKey: admin.publicKey },
      privateLog: true,
      runtime: { ...DEFAULT_RUNTIME_MANIFEST, js: 'quickjs-ng@0.32.0' },
    })
    for (const blindHostMode of [false, true]) {
      expect(() => new TopicKernel({ genesis: legacy.genesisBytes, cas, blindHostMode }))
        .toThrow('UNSUPPORTED_REDUCER_RUNTIME')
    }
    expect(REPLAY_ENGINE_REF).not.toBe('cas:sha256-064362b605cd7fa30df087bd8e1b83754c23a8f1a595d90e00473db0e61dd692')
  })

  it('checkRuntimeManifestCompatibility accepts any subset of supported builtins and rejects any version/engine drift', () => {
    const builtinNames = Object.keys(DEFAULT_RUNTIME_MANIFEST.builtins)
    fc.assert(
      fc.property(
        fc.subarray(builtinNames),
        fc.boolean(),
        fc.boolean(),
        (subset, badJs, badBuiltin) => {
          const builtins: Record<string, string> = {}
          for (const name of subset) {
            builtins[name] = DEFAULT_RUNTIME_MANIFEST.builtins[name]!
          }
          if (badBuiltin && subset.length > 0) {
            builtins[subset[0]!] = `${builtins[subset[0]!]}-mutated`
          }
          const manifest = {
            js: badJs ? `${DEFAULT_RUNTIME_MANIFEST.js}-next` : DEFAULT_RUNTIME_MANIFEST.js,
            builtins,
          }
          const res = checkRuntimeManifestCompatibility(manifest)
          const shouldPass = !badJs && !(badBuiltin && subset.length > 0)
          expect(res.ok).toBe(shouldPass)
        },
      ),
      { numRuns: 100 },
    )
  })

  it('planReducerSync never modifies sealed topics or their pinned imports and is idempotent after applying input', async () => {
    const arbTopicName = fc.constantFrom('a', 'b', 'c', 'd')
    const arbCode = fc.constantFrom(
      'export default { reduce(s) { return { ok: true, state: 1 } } }',
      'export default { reduce(s) { return { ok: true, state: 2 } } }',
      'export default { reduce(s) { return { ok: true, state: 3 } } }',
    )
    await fc.assert(
      fc.asyncProperty(
        fc.dictionary(arbTopicName, arbCode, { minKeys: 1, maxKeys: 4 }),
        fc.dictionary(arbTopicName, arbCode, { minKeys: 1, maxKeys: 4 }),
        fc.subarray(['a', 'b', 'c', 'd']),
        async (initialCode, desiredCode, sealedList) => {
          const currentImports: Record<string, string> = {}
          const currentTopics: Record<string, { readonly module: string }> = {}
          for (const [t, src] of Object.entries(initialCode)) {
            currentImports[`app/${t}`] = `cas:sha256-${computeCasHash(utf8(src))}`
            currentTopics[t] = { module: `app/${t}` }
          }
          const desiredImports: Record<string, string> = {}
          const desiredTopics: Record<string, { readonly module: string }> = {}
          for (const [t, src] of Object.entries(desiredCode)) {
            desiredImports[`app/${t}`] = src
            desiredTopics[t] = { module: `app/${t}` }
          }
          const seals = { reducers: Object.fromEntries(sealedList.map(t => [t, true as const])) }
          const sealedSet = new Set(sealedList)

          const plan = await planReducerSync({
            current: { imports: currentImports, topics: currentTopics },
            imports: desiredImports,
            topics: desiredTopics,
            seals,
          })
          if (sealedList.some(topic => currentTopics[topic] !== undefined)) expect(plan.changedImports).toEqual([])

          // Invariant 1: plan.input never touches a sealed topic or an import pinned by a sealed topic.
          for (const t of sealedSet) {
            expect(plan.input?.topics?.[t]).toBeUndefined()
            if (currentTopics[t] !== undefined) {
              expect(plan.input?.imports?.[currentTopics[t].module]).toBeUndefined()
            }
          }

          // Invariant 2: applying plan.input yields a fixed point (second plan has input === null).
          const nextImports = { ...currentImports, ...(plan.input?.imports ?? {}) }
          const nextTopics = { ...currentTopics, ...(plan.input?.topics ?? {}) }
          const second = await planReducerSync({
            current: { imports: nextImports, topics: nextTopics },
            imports: desiredImports,
            topics: desiredTopics,
            seals,
          })
          expect(second.input).toBeNull()
          expect(second.blockedBySeals).toEqual(plan.blockedBySeals)
        },
      ),
      { numRuns: 40 },
    )
  })

  it('pins sealed policy defaults and wildcard precedence on full and blind replicas', async () => {
    const admin = await createSigningIdentity()
    const authority = await createSigningIdentity()
    const changes: readonly JsonValue[] = [
      { builders: [admin.publicKey] },
      { auditors: [admin.publicKey] },
      { threshold: 1 },
      { requireAudit: false },
      { requireMountApproval: null },
      { requireVerifiable: { reducers: false } },
    ]
    await fc.assert(fc.asyncProperty(
      fc.constantFrom('frozen' as const, 'append-only' as const),
      fc.boolean(),
      fc.constantFrom(...changes),
      async (mode, wildcard, change) => {
        const created = await createLogGenesis({
          creator: { publicKey: admin.publicKey },
          privateLog: true,
          builders: {
            builders: [authority.publicKey], auditors: [authority.publicKey], threshold: 2, requireAudit: true,
            requireMountApproval: 'registry', requireVerifiable: { reducers: true },
            topicPolicies: { [wildcard ? '*' : 'ledger']: {} },
          },
          seals: { reducers: ['$reducers'], paths: [{ topic: '$builders', path: 'topicPolicies', mode }] },
        })
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        for (const node of created.casNodes) await cas.put(node.bytes, [], node.partition)
        const full = new TopicKernel({ genesis: created.genesisBytes, cas })
        const blind = new TopicKernel({ genesis: created.genesisBytes, cas, blindHostMode: true })
        const ops = await Promise.all([
          change,
          { action: 'setTopicPolicy', topic: 'notes', policy: {} },
        ].map((input, i) => signedKernelOp({
          logId: full.logId, author: admin, authorTimestampMs: BigInt(i + 100), operationId: `policy-${i}`,
          visibility: 'public', updates: [{ topic: '$builders', input }],
        })))
        await full.materialize(ops)
        await blind.materialize(ops)
        expect(full.outcomeOf(bytesToHex(ops[0]!.opId))?.rejectionCode).toBe('seal:upgrade_policy_locked')
        expect(full.outcomeOf(bytesToHex(ops[1]!.opId))?.outcome).toBe(mode === 'append-only' && !wildcard ? 'accepted' : 'rejected')
        expect(full.partitionRoots().public).toEqual(blind.partitionRoots().public)
      },
    ), { numRuns: 20 })
  })

  it('replays a forward-only join with a private multi-file package from mailbox facts', async () => {
    const pkg = {
      name: 'app/counter',
      version: '1.0.0',
      files: {
        'index.js': "import { delta } from './delta.js'; export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + delta(tx.payload) }; }, query(s) { return s ?? 0; } };",
        'delta.js': 'export const delta = value => value;',
      },
      exports: { '.': 'index.js' },
    }
    await fc.assert(fc.asyncProperty(fc.boolean(), fc.integer({ min: 1, max: 100 }), async (alias, value) => {
      const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const reader = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const created = await createLogGenesis({
        creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey },
        privateLog: true,
      })
      const owner = await createApplicationSession({
        device: admin, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]),
      })
      const newcomer = await createApplicationSession({ device: reader, genesis: created.genesisBytes, casNodes: created.casNodes })
      try {
        const extraFiles = alias ? {} : Object.fromEntries(
          Array.from({ length: MAX_PRIVATE_REDUCER_CAS_NODES }, (_, i) => [`file-${i}.js`, `export default ${i};`]),
        )
        const { input } = await planPrivateReducerSync({
          current: null,
          packages: { 'app/counter': { ...pkg, files: { ...pkg.files, ...extraFiles } } },
        })
        const nodes = input!.casNodes!
        const firstBatch = nodes.length > MAX_PRIVATE_REDUCER_CAS_NODES ? nodes.slice(0, MAX_PRIVATE_REDUCER_CAS_NODES) : []
        if (firstBatch.length > 0) {
          expect((await (await owner.updatePrivateReducers({ casNodes: firstBatch })).materialized()).outcome).toBe('accepted')
        }
        const module = alias ? 'app/counter' : input!.imports!['app/counter']!
        const installed = await owner.updatePrivateReducers({
          ...(alias ? { imports: input!.imports! } : {}),
          casNodes: nodes.slice(firstBatch.length),
          topics: { counter: { module } },
        })
        expect((await installed.materialized()).outcome).toBe('accepted')
        const write = async (delta: number) => (await (await owner.submit({
          updates: [{ topic: 'counter', input: delta }],
        })).materialized()).outcome
        expect(await write(100)).toBe('accepted')
        const admission = await owner.admitMember({
          publicKey: reader.identity.publicKey, wrapKey: reader.wrapKey.publicKey, history: 'from-join',
        })
        expect((await admission.materialized()).outcome).toBe('accepted')
        expect(await write(value)).toBe('accepted')
        await newcomer.mergeFacts(await owner.exportFacts({ includePrivateCas: false }))
        expect(newcomer.hasEpochKey(0)).toBe(false)
        expect((await newcomer.query('counter')).value).toBe(value)
      } finally {
        await Promise.all([owner.close(), newcomer.close()])
      }
    }), { numRuns: 6 })
  })

  it('stateful adversarial attestedReducers + topicPolicies + $seals preserves authority invariant and blind-host parity', async () => {
    const admin = await createSigningIdentity()
    const authority = await createSigningIdentity()
    const rogue = await createSigningIdentity()

    const modV1 = 'export default { reduce(s) { return { ok: true, state: 1 } } }'
    const modV2 = 'export default { reduce(s) { return { ok: true, state: 2 } } }'
    const modEvil = 'export default { reduce(s) { return { ok: true, state: -1 } } }'
    const v1Hash = computeCasHash(utf8(modV1))
    const v2Hash = computeCasHash(utf8(modV2))
    const evilHash = computeCasHash(utf8(modEvil))
    const v1Ref = `cas:sha256-${v1Hash}`
    const v2Ref = `cas:sha256-${v2Hash}`
    const evilRef = `cas:sha256-${evilHash}`
    const allowedRefs = new Set([v1Ref, v2Ref])

    const validClaimV2 = await signClaim({
      kind: 'build',
      drvRef: `cas:sha256-${'bb'.repeat(32)}`,
      outputRef: v2Ref,
      runtime: DEFAULT_RUNTIME_MANIFEST.js,
    }, authority.publicKey, authority.privateKey) as unknown as JsonValue
    const rogueClaimEvil = await signClaim({
      kind: 'build',
      drvRef: `cas:sha256-${'cc'.repeat(32)}`,
      outputRef: evilRef,
      runtime: DEFAULT_RUNTIME_MANIFEST.js,
    }, rogue.publicKey, rogue.privateKey) as unknown as JsonValue

    const created = await createLogGenesis({
      creator: { publicKey: admin.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      imports: { 'app/ledger': modV1, 'app/notes': modV1 },
      topics: { ledger: { module: 'app/ledger' }, notes: { module: 'app/notes' } },
      builders: {
        builders: [authority.publicKey],
        threshold: 1,
        topicPolicies: {
          ledger: { authorities: [authority.publicKey], threshold: 1, allowAdminBypass: false },
        },
      },
      seals: {
        reducers: ['$reducers'],
        paths: [{ topic: '$builders', path: 'topicPolicies', mode: 'append-only' }],
      },
    })

    type Action =
      | { readonly kind: 'admin_evil_direct' }
      | { readonly kind: 'admin_evil_alias' }
      | { readonly kind: 'admin_rogue_claim' }
      | { readonly kind: 'admin_delete_ledger' }
      | { readonly kind: 'admin_remove_policy' }
      | { readonly kind: 'admin_valid_v2' }
      | { readonly kind: 'admin_notes_free' }
      | { readonly kind: 'admin_min_ver'; readonly ver: string }

    const arbAction: fc.Arbitrary<Action> = fc.oneof(
      fc.constant<Action>({ kind: 'admin_evil_direct' }),
      fc.constant<Action>({ kind: 'admin_evil_alias' }),
      fc.constant<Action>({ kind: 'admin_rogue_claim' }),
      fc.constant<Action>({ kind: 'admin_delete_ledger' }),
      fc.constant<Action>({ kind: 'admin_remove_policy' }),
      fc.constant<Action>({ kind: 'admin_valid_v2' }),
      fc.constant<Action>({ kind: 'admin_notes_free' }),
      fc.constantFrom('0.1.0', '0.2.0', 'not-a-semver').map<Action>(ver => ({ kind: 'admin_min_ver', ver })),
    )

    await fc.assert(
      fc.asyncProperty(fc.array(arbAction, { minLength: 1, maxLength: 10 }), async actions => {
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const extraNodes = [
          { hash: v2Hash, bytes: utf8(modV2), partition: 'public' as const },
          { hash: evilHash, bytes: utf8(modEvil), partition: 'public' as const },
        ]
        for (const n of [...created.casNodes, ...extraNodes]) {
          await cas.put(n.bytes, [], n.partition)
        }
        const kernel = new TopicKernel({ genesis: created.genesisBytes, cas })
        const ops = []
        let ts = 100n
        for (let i = 0; i < actions.length; i++) {
          const act = actions[i]!
          ts += 10n
          const update = (() => {
            switch (act.kind) {
              case 'admin_evil_direct':
                return { topic: '$reducers', input: { topics: { ledger: { module: evilRef } } } }
              case 'admin_evil_alias':
                return { topic: '$reducers', input: { imports: { 'app/ledger': evilRef } } }
              case 'admin_rogue_claim':
                return { topic: '$reducers', input: { imports: { 'app/ledger': evilRef }, attestations: [rogueClaimEvil] } }
              case 'admin_delete_ledger':
                return { topic: '$reducers', input: { topics: { ledger: null } } }
              case 'admin_remove_policy':
                return { topic: '$builders', input: { action: 'removeTopicPolicy', topic: 'ledger' } }
              case 'admin_valid_v2':
                return { topic: '$reducers', input: { imports: { 'app/ledger': v2Ref }, attestations: [validClaimV2] } }
              case 'admin_notes_free':
                return { topic: '$reducers', input: { imports: { 'app/notes': v2Ref } } }
              case 'admin_min_ver':
                return { topic: '$admission', input: { action: 'setMinClientVersion', version: act.ver } }
            }
          })()
          ops.push(await signedKernelOp({
            logId: kernel.logId,
            author: admin,
            authorTimestampMs: ts,
            operationId: `act-${i}`,
            visibility: 'public',
            updates: [update],
          }))
        }

        await kernel.materialize(ops)
        const reducers = kernel.topic('$reducers') as {
          readonly imports: Readonly<Record<string, string>>
          readonly topics: Readonly<Record<string, { readonly module: string }>>
        }
        // Invariant 1: `ledger` still exists and resolves ONLY to an authority-attested ref (`v1Ref` or `v2Ref`).
        expect(reducers.topics.ledger).toBeDefined()
        const resolvedLedger = reducers.imports[reducers.topics.ledger!.module] ?? reducers.topics.ledger!.module
        expect(allowedRefs.has(resolvedLedger)).toBe(true)

        // Invariant 2: `$admission.minClientVersion`, if set, is ALWAYS valid SemVer.
        const adm = kernel.topic('$admission') as { readonly minClientVersion?: unknown }
        if (adm.minClientVersion !== undefined) expect(isValidSemver(adm.minClientVersion)).toBe(true)

        // Invariant 3: blind host derives byte-identical public partition root and control topics!
        const blindKernel = new TopicKernel({ genesis: created.genesisBytes, cas, blindHostMode: true })
        const blindRes = await blindKernel.materialize(ops)
        expect(blindKernel.partitionRoots().public!.stateRoot).toBe(kernel.partitionRoots().public!.stateRoot)
        const blind = await replayBlindHostControl({
          genesis: created.genesis,
          publicOps: ops,
          publicCasNodes: [...created.casNodes, ...extraNodes].filter(n => n.partition === 'public'),
        })
        expect(blind.stateRoot).toBe(blindRes.revision.stateRoot)
      }),
      { numRuns: 10 },
    )
  })

  it('KeyedMap two-level split (>128 buckets) matches flat map reads and sorted entries (commit 23ba941)', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 135, max: 180 }),
        fc.integer({ min: 1, max: 9999 }),
        (bucketCount, seed) => {
          const flat: Record<string, number> = {}
          const twoLevel: Record<string, Record<string, Record<string, number>>> = {}
          for (let i = 0; i < bucketCount; i++) {
            const b = ((i * 7 + seed) % 256).toString(16).padStart(2, '0')
            const pk = `${b}${i.toString(16).padStart(3902, '0')}`
            const val = i + 1
            flat[pk] = val
            const d0 = pk[0]!
            const d1 = pk[1]!
            const lvl1 = twoLevel[d0] ?? (twoLevel[d0] = {})
            const leaf = lvl1[d1] ?? (lvl1[d1] = {})
            leaf[pk] = val
          }
          expect(keyedMapEntries(twoLevel as unknown as KeyedMap<number>)).toEqual(keyedMapEntries(flat))
          for (const [k, v] of Object.entries(flat)) {
            expect(keyedMapGet(twoLevel as unknown as KeyedMap<number>, k)).toBe(v)
          }
        },
      ),
      { numRuns: 20 },
    )
  })

  it('QuickJS string bridge preserves UTF-16 code units including U+0000 and lone surrogates (commit 9b721e5)', async () => {
    const sandbox = new QuickJsSandbox()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const echoSrc = 'export default { reduce(_s, tx) { return { ok: true, state: { s: tx.payload.s, len: tx.payload.s.length } }; } }'
    const modHash = await cas.put(utf8(echoSrc), [], 'public')
    const modRef = `cas:sha256-${modHash}`

    const arbEdgeString = fc.array(
      fc.oneof(
        fc.constant('\u0000'),
        fc.constant('\uD800'),
        fc.constant('\uDC00'),
        fc.constant('\uDFFF'),
        fc.constant('🚀'),
        fc.constant('a'),
      ),
      { minLength: 0, maxLength: 24 },
    ).map(parts => parts.join(''))

    try {
      await fc.assert(
        fc.asyncProperty(arbEdgeString, async sample => {
          const res = await sandbox.invoke({
            cas,
            casPartition: 'public',
            moduleSpecifier: modRef,
            exportName: 'default',
            logId: '00'.repeat(32),
            method: 'reduce',
            imports: {},
            builtins: {},
            topicBindings: {},
            state: null,
            payload: { s: sample },
            tx: {
              logId: '00'.repeat(32),
              opId: '11'.repeat(32),
              operationId: 'op-1',
              author: '22'.repeat(1952),
              authorTimestampMs: 1,
              visibility: 'public',
            },
            topics: {},
            readOnly: false,
            executionState: null,
            publicOnly: true,
            maxMemoryBytes: 32 * 1024 * 1024,
            maxFuel: 50_000,
          })
          expect(res.ok).toBe(true)
          if (!res.ok) return
          const out = res.value as { readonly ok: boolean; readonly state: { readonly s: string; readonly len: number } }
          expect(out.ok).toBe(true)
          expect(out.state.len).toBe(sample.length)
          expect(out.state.s).toBe(sample)
        }),
        { numRuns: 25 },
      )
    } finally {
      sandbox.dispose()
    }
  })

  it('evaluateBranchRead and resolveBranchForPrincipal fail closed for unauthorized principals (commit 16a424b)', () => {
    const pkAllowed = 'aa'.repeat(1952)
    const pkStranger = 'bb'.repeat(1952)
    const members: readonly BranchAdmissionMemberLike[] = [
      {
        publicKey: pkAllowed,
        attested: {
          accountId: 'acc-allowed',
          attestation: { payload: { publicKey: pkAllowed, groups: ['team:core'] } },
        },
      },
      {
        publicKey: pkStranger,
        attested: {
          accountId: 'acc-stranger',
          attestation: { payload: { publicKey: pkStranger, groups: ['team:other'] } },
        },
      },
    ]

    fc.assert(
      fc.property(
        fc.constantFrom<'members' | 'restricted'>('members', 'restricted'),
        fc.boolean(),
        fc.boolean(),
        (mode, hidden, isAnonymous) => {
          const state: BranchStateLike = {
            defaultBranch: 'main',
            branches: {
              main: {
                policy: {
                  kind: 'shared',
                  read: mode === 'members'
                    ? { mode: 'members', hidden }
                    : { mode: 'restricted', hidden, accounts: ['acc-allowed'], groups: ['team:core'], keys: [pkAllowed] },
                },
              },
            },
            routes: { 'account:acc-stranger': 'main', [`pk:${pkStranger}`]: 'main' },
          }
          const stranger: BranchReadPrincipal = isAnonymous
            ? { isAnonymous: true }
            : { accountId: 'acc-stranger', keys: [pkStranger], isAnonymous: false }
          const canRead = evaluateBranchRead(state, 'main', stranger, branchAdmissionFromMembers(members))
          const resolved = resolveBranchForPrincipal(state, stranger, branchAdmissionFromMembers(members))

          const shouldAllow = mode === 'members' && !isAnonymous
          expect(canRead.allowed).toBe(shouldAllow)
          if (!shouldAllow) {
            // Fail-closed: never resolves a restricted/member-only default branch to an unpermitted viewer!
            expect(resolved.branch).toBeNull()
            expect(resolved.readable).toEqual([])
          } else {
            expect(resolved.branch).toBe('main')
          }

          // Unknown branch always fails closed and hidden.
          expect(evaluateBranchRead(state, 'nonexistent', { isOwner: true }, branchAdmissionFromMembers(members))).toEqual({ allowed: false, hidden: true })
        },
      ),
      { numRuns: 30 },
    )
  })
})
