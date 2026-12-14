import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { checkRuntimeManifestCompatibility, compareSemver, DEFAULT_RUNTIME_MANIFEST, isValidSemver } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmissionMemberLike, type BranchReadPrincipal, type BranchStateLike } from '@chronolog/protocol'
import { keyedMapEntries, keyedMapGet, type KeyedMap } from '@chronolog/peer-session'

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
