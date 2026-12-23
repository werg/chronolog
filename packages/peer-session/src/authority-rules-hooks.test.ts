import binaryen from 'binaryen'
import { beforeEach, describe, expect, it } from 'vitest'
import { resetWasmCompileCounters, setSyncWasmCompiles, utf8, WASM_SYNC_COMPILE_LIMIT, wasmCompileCounters } from '@chronolog/canonical'
import { STANDARD_AUTHORITY_RULES_REF } from '@chronolog/authority'
import { encodeKernelCbor } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { clearPinnedWasmCache, pinnedWasmCounters, resetPinnedWasmCounters } from '@chronolog/materializer/pinned-wasm'
import {
  admitAs,
  applyAuthorityEntry,
  AuthorityRegisters,
  clearAuthorityHooks,
  createAuthorityEntry,
  evaluationOf,
  prepareAuthorityHooks,
  replayAuthority,
  type AuthorityApplyResult,
  type AuthorityAssertion,
  type AuthorityHookBody,
} from './datalog-authority.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { programRef } from './program-bodies.js'

/**
 * Pinned authority hooks (docs/AUTHORITY_MODEL.md §5, docs/SOVEREIGN_DOMAINS.md §5): the hooks of
 * the rule set in force at a fact's position only narrow what the rules allowed, every replica
 * gets the same answer, and a rotation applies to facts after its own position.
 */

const T0 = 1_000_000
const owner = createLogIdentity()
const writer = createLogIdentity()
const outsider = createLogIdentity()

function wat(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try { return new Uint8Array(module.emitBinary()) } finally { module.dispose() }
}

/** A hook module exporting `kind`, whose body (over input at $p, length $n) is `body`. */
function hook(kind: 'authorize' | 'post', body: string): AuthorityHookBody {
  const wasm = wat(`(module
  (memory (export "memory") 1 4)
  (func (export "alloc") (param $n i32) (result i32) (i32.const 1024))
  (func (export "${kind}") (param $p i32) (param $n i32) (result i32)
    (local $i i32)
    ${body}))`)
  return { ref: programRef(wasm), wasm }
}

// Refuses a fact whose input carries the bytes "deny" anywhere, and allows any other
const DENY = `
    (block $done (loop $next
      (br_if $done (i32.gt_u (i32.add (local.get $i) (i32.const 4)) (local.get $n)))
      (if (i32.eq (i32.load (i32.add (local.get $p) (local.get $i))) (i32.const 0x796e6564))
        (then (return (i32.const 0))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))
    (i32.const 1)`
const denyHook = hook('authorize', DENY)
const denyPost = hook('post', DENY)
const allowAll = hook('authorize', '(i32.const 1)')
const answersTwo = hook('authorize', '(i32.const 2)')
const spins = hook('authorize', '(loop $forever (br $forever)) (i32.const 1)')

function setup() {
  const genesis = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: T0, domains: [{ domain: 'notes', topics: ['list'], isDefaultDomain: true }] }).genesis
  const rules = authorityGenesisOf(genesis)
  const step = (regs: AuthorityRegisters, by: typeof owner, t: number, assertions: readonly AuthorityAssertion[]): AuthorityApplyResult =>
    applyAuthorityEntry(rules, regs, evaluationOf(rules, regs), createAuthorityEntry({ logId: genesis.logId, author: by, authorTimeMs: t, assertions }).said, t)
  const base = ok(step(AuthorityRegisters.initial(rules), owner, T0, admitAs(writer.publicKeyHex, 'writer')))
  const bind = (regs: AuthorityRegisters, t: number, hooks: { authorize?: AuthorityHookBody; post?: AuthorityHookBody } | undefined) =>
    step(regs, owner, t, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, ...(hooks !== undefined ? { hooks } : {}) }])
  return { genesis, rules, step, base, bind }
}

const ok = (r: AuthorityApplyResult): AuthorityRegisters => {
  expect(r.ok ? 'ok' : `${r.code}: ${r.reason}`).toBe('ok')
  return (r as Extract<AuthorityApplyResult, { ok: true }>).registers
}
const code = (r: AuthorityApplyResult): string => (r.ok ? 'ok' : r.code)
// A writer's fact the deny hook refuses (its account id carries "deny") and one it allows
const denied = (): AuthorityAssertion[] => admitAs(outsider.publicKeyHex, 'reader', 'deny-me')
const allowed = (): AuthorityAssertion[] => admitAs(outsider.publicKeyHex, 'reader', 'welcome')

describe('pinned authority hooks', () => {
  beforeEach(() => resetPinnedWasmCounters())

  it('a narrowing hook refuses what it names, allows the rest, and a page without hooks never calls one', () => {
    const { step, base, bind } = setup()
    // The writer may not admit (no `admit`): the owner does, under the hook
    const t = T0 + 100
    const hooked = ok(bind(base, t, { authorize: denyHook }))
    resetPinnedWasmCounters()
    expect(code(step(hooked, owner, t + 1, denied()))).toBe('AUTHORITY_HOOK_REFUSED')
    expect(code(step(hooked, owner, t + 1, allowed()))).toBe('ok')
    expect(pinnedWasmCounters.hookCalls).toBe(2)
    // No hooks bound: no hook runs, whatever the fact
    resetPinnedWasmCounters()
    expect(code(step(base, owner, t + 1, denied()))).toBe('ok')
    expect(pinnedWasmCounters.hookCalls).toBe(0)
  })

  it('a hook never widens: a fact the rules refuse stays refused without consulting it, and only an answer of 1 allows', () => {
    const { step, base, bind } = setup()
    const t = T0 + 100
    const open = ok(bind(base, t, { authorize: allowAll }))
    resetPinnedWasmCounters()
    // The writer holds no `admit` and no `govern`: an allow-all hook changes nothing
    expect(code(step(open, writer, t + 1, allowed()))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(step(open, writer, t + 1, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF }]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(step(open, outsider, t + 1, allowed()))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(pinnedWasmCounters.hookCalls).toBe(0)
    // 2 is not 1; a hook out of fuel answers nothing
    expect(code(step(ok(bind(base, t, { authorize: answersTwo })), owner, t + 1, allowed()))).toBe('AUTHORITY_HOOK_REFUSED')
    expect(code(step(ok(bind(base, t, { authorize: spins })), owner, t + 1, allowed()))).toBe('AUTHORITY_HOOK_REFUSED')
  })

  it('the post hook judges the registers a fact leaves; a hook that does not compile is refused when bound', () => {
    const { step, base, bind } = setup()
    const t = T0 + 100
    const hooked = ok(bind(base, t, { post: denyPost }))
    expect(code(step(hooked, owner, t + 1, denied()))).toBe('AUTHORITY_HOOK_REFUSED')
    expect(code(step(hooked, owner, t + 1, allowed()))).toBe('ok')
    // An authorize body bound as the post hook lacks its export; bytes that are not wasm do not compile
    expect(code(bind(base, t, { post: denyHook }))).toBe('AUTHORITY_MALFORMED')
    const junk = utf8('not wasm')
    expect(code(bind(base, t, { authorize: { ref: programRef(junk), wasm: junk } }))).toBe('AUTHORITY_MALFORMED')
  })

  it('a rotation applies to facts after its own position: binding, then unbinding, a hook', () => {
    const { step, base, bind } = setup()
    const t = T0 + 100
    const hooked = ok(bind(base, t, { authorize: denyHook }))
    // At the rotation's own position the rules before it still stand
    expect(code(step(hooked, owner, t, denied()))).toBe('ok')
    expect(code(step(hooked, owner, t + 1, denied()))).toBe('AUTHORITY_HOOK_REFUSED')
    const unhooked = ok(bind(hooked, t + 2, undefined))
    expect(code(step(unhooked, owner, t + 2, denied()))).toBe('AUTHORITY_HOOK_REFUSED')
    expect(code(step(unhooked, owner, t + 3, denied()))).toBe('ok')
  })

  it('replicas folding the same facts reach the same registers and refusals, hooks included', () => {
    const { genesis, rules } = setup()
    const fact = (by: typeof owner, t: number, assertions: readonly AuthorityAssertion[]) =>
      ({ entry: createAuthorityEntry({ logId: genesis.logId, author: by, authorTimeMs: t, assertions }).said, timeMs: t })
    const facts = [
      fact(owner, T0, admitAs(writer.publicKeyHex, 'writer')),
      fact(owner, T0 + 10, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { authorize: denyHook, post: denyPost } }]),
      fact(owner, T0 + 20, denied()),
      fact(owner, T0 + 30, allowed()),
      fact(writer, T0 + 40, admitAs(createLogIdentity().publicKeyHex, 'reader', 'deny')),
    ]
    const a = replayAuthority(rules, facts)
    const b = replayAuthority(rules, facts)
    expect(a.rejected).toBe(2)
    expect(b.rejected).toBe(a.rejected)
    expect(encodeKernelCbor(b.registers.toRecord() as never)).toEqual(encodeKernelCbor(a.registers.toRecord() as never))
    // Restored from its record, a replica runs the same hooks without fetching a body
    const restored = AuthorityRegisters.fromRecord(a.registers.toRecord())
    const late = fact(owner, T0 + 50, admitAs(createLogIdentity().publicKeyHex, 'reader', 'deny-2'))
    expect(code(applyAuthorityEntry(rules, restored, evaluationOf(rules, restored), late.entry, late.timeMs))).toBe('AUTHORITY_HOOK_REFUSED')
  })
})

describe('pinned authority hooks compile asynchronously before the fold', () => {
  /** `DENY` (or allow-all) with 70 KB of data: a large module that answers the same. */
  const large = (body: string): AuthorityHookBody => {
    const wasm = wat(`(module
  (memory (export "memory") 2 4)
  (data (i32.const 2048) "${'x'.repeat(70_000)}")
  (func (export "alloc") (param $n i32) (result i32) (i32.const 1024))
  (func (export "authorize") (param $p i32) (param $n i32) (result i32)
    (local $i i32)
    ${body}))`)
    return { ref: programRef(wasm), wasm }
  }

  it('a large hook body bound by the facts compiles before the fold, which compiles nothing; outcomes match the sync-only path', async () => {
    const { genesis, rules } = setup()
    const big = large(DENY)
    expect(big.wasm.byteLength).toBeGreaterThan(WASM_SYNC_COMPILE_LIMIT)
    const fact = (by: typeof owner, t: number, assertions: readonly AuthorityAssertion[]) =>
      ({ entry: createAuthorityEntry({ logId: genesis.logId, author: by, authorTimeMs: t, assertions }).said, timeMs: t })
    const facts = [
      fact(owner, T0, admitAs(writer.publicKeyHex, 'writer')),
      fact(owner, T0 + 10, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { authorize: big } }]),
      fact(owner, T0 + 20, denied()),
      fact(owner, T0 + 30, allowed()),
    ]
    const run = async (prepare: boolean) => {
      clearPinnedWasmCache()
      clearAuthorityHooks()
      resetWasmCompileCounters()
      if (prepare) await prepareAuthorityHooks({ entries: facts.map(f => f.entry) })
      const replayed = replayAuthority(rules, facts)
      return { rejected: replayed.rejected, record: encodeKernelCbor(replayed.registers.toRecord()), counters: { ...wasmCompileCounters } }
    }
    const prepared = await run(true)
    expect(prepared.rejected).toBe(1)
    expect(prepared.counters).toMatchObject({ async: 1, sync: 0, syncLarge: 0 })
    setSyncWasmCompiles(true)
    let syncOnly: Awaited<ReturnType<typeof run>>
    try { syncOnly = await run(false) } finally { setSyncWasmCompiles(false) }
    expect(syncOnly.counters).toMatchObject({ async: 0, sync: 1, syncLarge: 1 })
    expect(syncOnly.rejected).toBe(prepared.rejected)
    expect(syncOnly.record).toEqual(prepared.record)
  })

  it('a body that does not stand for its ref is never compiled under that ref: the fold still runs the real hook', async () => {
    const { genesis, rules } = setup()
    const big = large(DENY)
    const impostor = large('(i32.const 1)')
    clearPinnedWasmCache()
    clearAuthorityHooks()
    resetWasmCompileCounters()
    // A fact naming the real ref with another body (which its fold refuses) prepares nothing
    const forged = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: T0 + 5, assertions: [
      { relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { authorize: { ref: big.ref, wasm: impostor.wasm } } },
    ] })
    await prepareAuthorityHooks({ entries: [forged.said] })
    expect(wasmCompileCounters.async).toBe(0)
    const fact = (t: number, assertions: readonly AuthorityAssertion[]) =>
      ({ entry: createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: t, assertions }).said, timeMs: t })
    const replayed = replayAuthority(rules, [
      fact(T0, admitAs(writer.publicKeyHex, 'writer')),
      fact(T0 + 10, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { authorize: big } }]),
      fact(T0 + 20, denied()),
    ])
    // The real hook refused the denied fact; an allow-all module cached under its ref would not
    expect(replayed.rejected).toBe(1)
  })

  it('a page whose authority binds a large hook: the service (submit) and a session (ingest) compile it before their folds; outcomes match the sync-only path', async () => {
    const big = large(DENY)
    const service = createLogIdentity()
    const base = Date.now() - 60_000
    const run = async () => {
      clearPinnedWasmCache()
      clearAuthorityHooks()
      resetWasmCompileCounters()
      // The same times in both runs, so their folds compare byte for byte
      let t = base
      const now = () => (t += 1)
      const host = new LogService({ identity: service, store: new MemoryBytesStore(), autoAnchor: false, now })
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
      const open = async (who: typeof owner) => {
        const session = new LogSession({ logId: genesis.logId, identity: who, host, domains: genesis.domains, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() }, now })
        await session.bootFromHost({ checkpoints: false })
        return session
      }
      const admin = await open(owner)
      // The service folds each submission (compiling the hook it binds, then running it)
      const codes: string[] = []
      for (const assertions of [
        [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { authorize: big } }] as AuthorityAssertion[],
        denied(),
        allowed(),
      ]) {
        const res = await admin.submitAuthority(assertions)
        codes.push(res.ok ? 'ok' : res.code)
      }
      const serviceLarge = wasmCompileCounters.syncLarge
      // A device that never compiled the hook folds the page's authority from the start
      clearPinnedWasmCache()
      clearAuthorityHooks()
      const reader = await open(writer)
      // The two runs' logs have ids of their own, and with them the facts that wrote the seats
      const registers = reader.authority!.latest().registers.toRecord()
      const record = encodeKernelCbor({ ...registers, seats: new Map([...registers.seats].map(([who, seat]) => [who, { ...seat, fact: null, who: null }])) })
      await admin.close()
      await reader.close()
      return { codes, record, serviceLarge, sessionLarge: wasmCompileCounters.syncLarge - serviceLarge }
    }
    const prepared = await run()
    expect(prepared.codes).toEqual(['ok', 'AUTHORITY_HOOK_REFUSED', 'ok'])
    expect(prepared.serviceLarge).toBe(0)
    expect(prepared.sessionLarge).toBe(0)
    setSyncWasmCompiles(true)
    let syncOnly: Awaited<ReturnType<typeof run>>
    try { syncOnly = await run() } finally { setSyncWasmCompiles(false) }
    expect(syncOnly.serviceLarge).toBeGreaterThan(0)
    expect(syncOnly.sessionLarge).toBeGreaterThan(0)
    expect(syncOnly.codes).toEqual(prepared.codes)
    expect(syncOnly.record).toEqual(prepared.record)
  })
})
