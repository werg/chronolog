/**
 * Authority hooks (docs/SOVEREIGN_DOMAINS.md §5): optional pinned WASM programs an
 * `authority_rules` binding names, run through the shared pinned runner
 * (`@chronolog/materializer/pinned-wasm`). They can only narrow what the rules allow:
 * - `authorize` runs on an entry of the authority the rules and the runtime already accepted; returning
 *   anything but 1 refuses the entry (`AUTHORITY_HOOK_REFUSED`).
 * - `post` runs on the registers before and after that entry; anything but 1 refuses it.
 * A hook never runs instead of the rules, so a hook that always answers 1 changes nothing.
 * Running out of instructions, trapping or answering malformed refuses the entry the same way on
 * every replica. Hooks read only authority registers (v1): their input is the canonical CBOR below.
 *
 * Input (`chronolog/authority-hook/v1`), canonical CBOR, people named by the ids of their keys:
 *   authorize: ['chronolog/authority-hook/v1', 'authorize', logId, time, registers, entry]
 *   post:      ['chronolog/authority-hook/v1', 'post', logId, time, before, after, entry]
 * where `entry` is `[author, [[relation, { field: value, … }], ...]]`, the fields as the entry has them, and `registers` is `registersView`.
 */
import { encodeKernelCbor } from '@chronolog/kernel'
import type { LogEntry } from '@chronolog/kernel'
import { callPinnedWasm, compiledPinnedWasm, compilePinnedWasmAsync, type PinnedWasm } from '@chronolog/materializer/pinned-wasm'
import type { AuthorityRegisters } from './datalog-authority.js'

export type AuthorityHookKind = 'authorize' | 'post'

/** A hook's linear memory cap. */
export const AUTHORITY_HOOK_MEMORY_BYTES = 16 * 65536
/** The instruction budget of one hook call (input allocation included). */
export const AUTHORITY_HOOK_MAX_INSTRUCTIONS = 20_000_000

const HOOK_TAG = 'chronolog/authority-hook/v1'

const byKey = <T>(rows: [string, T][]): [string, T][] => rows.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

const VIEWS = new WeakMap<AuthorityRegisters, unknown>()

/**
 * The registers a hook reads (v1), canonical and sorted: grants (`[subject, role, target, until]`,
 * until -1 for none), roles (`[name, caps]`), group members (`[group, member, until]`), inheritance
 * cuts, accounts, removed devices, seals, bindings (`[topic, domain, programHash]`), admission
 * settings (`[mode, scope, defaultRole]`), group epochs and the quorum (`QuorumConfig`, null for none). One view per
 * register snapshot.
 */
export function registersView(regs: AuthorityRegisters): unknown {
  const cached = VIEWS.get(regs)
  if (cached !== undefined) return cached
  const rows = <T extends readonly unknown[]>(xs: T[]): T[] => xs.sort((x, y) => {
    const a = JSON.stringify(x)
    const b = JSON.stringify(y)
    return a < b ? -1 : a > b ? 1 : 0
  })
  const view = [
    rows([...regs.grants.values()].map(g => [g.subject, g.role, g.target, g.untilMs ?? -1] as const)),
    byKey([...regs.roleDefs].map(([n, r]) => [n, [...r.caps]])),
    rows([...regs.groupMembers.values()].map(m => [m.group, m.member, m.untilMs ?? -1] as const)),
    [...regs.cuts].sort(),
    byKey([...regs.accounts]),
    [...regs.revoked.keys()].sort(),
    [...regs.seals].sort(),
    byKey([...regs.bindings.values()].flatMap(b => b.topics.map((t): [string, string[]] => [t, [b.domain, b.programHash]]))),
    [regs.admissionMode, regs.approvalScope, regs.defaultRole ?? ''],
    byKey([...regs.groups].map(([g, e]) => [g, e.currentEpoch])),
    regs.quorum,
  ]
  VIEWS.set(regs, view)
  return view
}

type Stated = Pick<LogEntry, 'by' | 'says'>
const view = ({ by, says }: Stated): unknown => [by, says.map(({ relation, value }) => [relation, value])]

const hookOptions = (kind: AuthorityHookKind) => ({ memoryMaxBytes: AUTHORITY_HOOK_MEMORY_BYTES, exports: [kind], forbidFloats: true })

/**
 * Compile a hook body (named by its checked `ref`), or throw `PinnedWasmRejectedError`. A body
 * `compileAuthorityHookAsync` compiled is taken from the cache (no compile here).
 */
export function compileAuthorityHook(kind: AuthorityHookKind, ref: string, bytes: Uint8Array): PinnedWasm {
  return compiledPinnedWasm(ref, bytes, hookOptions(kind))
}

/** `compileAuthorityHook` off this thread's critical path: the fold's later compile is a cache hit. */
export function compileAuthorityHookAsync(kind: AuthorityHookKind, ref: string, bytes: Uint8Array): Promise<PinnedWasm> {
  return compilePinnedWasmAsync(ref, bytes, hookOptions(kind))
}

function allows(program: PinnedWasm, kind: AuthorityHookKind, input: unknown): boolean {
  const outcome = callPinnedWasm(program, kind, encodeKernelCbor(input), {
    kind: 'hook',
    maxInstructions: AUTHORITY_HOOK_MAX_INSTRUCTIONS,
    result: 'i32',
  })
  // The host refusing memory below the hook's own cap is no answer of the hook's
  if (!outcome.ok && outcome.reason === 'memory') throw new Error('AUTHORITY_HOOK_HOST_FAULT: the host refused hook memory')
  return outcome.ok && outcome.result === 1
}

/** Whether the `authorize` hook lets an accepted entry stand. */
export function hookAuthorizes(program: PinnedWasm, logId: string, regs: AuthorityRegisters, entry: Stated, nowMs: number): boolean {
  return allows(program, 'authorize', [HOOK_TAG, 'authorize', logId, nowMs, registersView(regs), view(entry)])
}

/** Whether the `post` hook accepts the registers an accepted entry leaves. */
export function hookAcceptsPost(program: PinnedWasm, logId: string, before: AuthorityRegisters, after: AuthorityRegisters, entry: Stated, nowMs: number): boolean {
  return allows(program, 'post', [HOOK_TAG, 'post', logId, nowMs, registersView(before), registersView(after), view(entry)])
}
