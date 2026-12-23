/**
 * A log service's committed authority state, kept in O(changed) per authority fact.
 *
 * The authority index is the prolly tree whose root every authority statement signs
 * (`context.authorityRoot`): one entry per derived `subject_cap` tuple (proofs of what a subject
 * holds, with its expiry), one per key group
 * epoch (`proveGroupEpoch`), and one per register row, so a successor or a restore rebuilds the
 * same root from the same registers. The service keeps the same rows in its store. Both change by
 * the rows a fact changed: registers are diffed by reference (`clone` shares unchanged values), and
 * `subject_cap` by the snapshots of the incremental evaluation, which share unchanged sets.
 */
import { utf8 } from '@chronolog/canonical'
import { sv } from '@chronolog/authority'
import type { DatalogTuple, ReferenceResult } from '@chronolog/datalog'
import { encodeKernelCbor } from '@chronolog/kernel'
import { buildProllyTree, mutateProllyTree } from '@chronolog/prolly'
import type { ProllyMutation } from '@chronolog/prolly'
import type { ContentAddressedStore } from '@chronolog/records'
import {
  AuthorityRegisters,
  type AuthorityRegistersRecord,
  type DelegationGrant,
  type GroupEpochRegister,
  type ImportRegister,
} from './datalog-authority.js'

/** The prolly domain of the authority index (thin clients check proofs under it). */
export const AUTHORITY_INDEX_DOMAIN = 'authority:caps'

/** The derivation function an authority index root is the output of (its entry layout). */
export const AUTHORITY_INDEX_FUNCTION = 'chronolog/datalog/authority-index/v8'

/** The index key of a group epoch's on-log keys (`proveGroupEpoch`). */
export function groupEpochLookupKey(group: string, epoch: number): Uint8Array {
  return utf8(`group_epoch:${group}:${epoch}`)
}

/** The index key of a derived `subject_cap(subject, cap, target, until)` tuple (its value holds `until`). */
export function subjectCapLookupKey(subject: string, cap: string, target: string): Uint8Array {
  return utf8(`cap:${subject}\u0000${cap}\u0000${target}`)
}


/**
 * One register row: `m` a map entry, `s` a set member, `v` a scalar field, `g` a key group's head
 * (`currentEpoch`, `minWriteEpoch`, `startedMs`), `e` one epoch of a group (its key commitment and pseudonyms,
 * null when it lists none), `d` one entry of an import's delegation view cut
 * longer holds) and `p` one change staged for an import's next cut (`{ set }` or `{ removed }`).
 * An import's `m` row holds the rest of it. `value` undefined: the row is gone.
 */
export interface RegisterRow {
  readonly kind: 'm' | 's' | 'v' | 'g' | 'e' | 'd' | 'p'
  readonly field: string
  /** The map key or set member (`m`, `s`), the group (`g`, `e`), the import alias (`d`, `p`). */
  readonly key?: string
  readonly epoch?: number
  /** The view key of a grant (`d`, `p`). */
  readonly entry?: string
  readonly value: unknown
}

/** A row's path: unique per row, `/`-free segments (a store key suffix, and the index key after `reg:`). */
export function registerRowPath(row: Pick<RegisterRow, 'kind' | 'field' | 'key' | 'epoch' | 'entry'>): string {
  const seg = encodeURIComponent
  switch (row.kind) {
    case 'v':
      return `v/${seg(row.field)}`
    case 'g':
      return `g/${seg(row.key!)}`
    case 'e':
      return `e/${seg(row.key!)}/${row.epoch!}`
    case 'd':
    case 'p':
      return `${row.kind}/${seg(row.key!)}/${seg(row.entry!)}`
    default:
      return `${row.kind}/${seg(row.field)}/${seg(row.key!)}`
  }
}

function mapKey(field: string, k: unknown): string {
  if (typeof k !== 'string') throw new Error(`AUTHORITY_REGISTER_KEY: ${field} keys are strings`)
  return k
}

// An epoch may hold an empty pseudonym list or none: the rows keep which, and the list's order
const pseudonymList = (set: ReadonlySet<string> | undefined): string[] | null => (set === undefined ? null : [...set])
const NO_GROUPS: ReadonlyMap<string, GroupEpochRegister> = new Map()

function groupRows(prev: ReadonlyMap<string, GroupEpochRegister>, next: ReadonlyMap<string, GroupEpochRegister>, out: RegisterRow[]): void {
  for (const [group, g] of next) {
    const p = prev.get(group)
    if (p === undefined || p.currentEpoch !== g.currentEpoch || p.minWriteEpoch !== g.minWriteEpoch || p.startedMs !== g.startedMs) {
      out.push({ kind: 'g', field: 'groups', key: group, value: { currentEpoch: g.currentEpoch, minWriteEpoch: g.minWriteEpoch, startedMs: g.startedMs } })
    }
    for (const [epoch, keyCommitment] of g.commitments) {
      const pseudonyms = g.pseudonyms.get(epoch)
      // Pseudonym sets are copied on write: an unchanged epoch shares its set
      if (p !== undefined && p.commitments.get(epoch) === keyCommitment && p.pseudonyms.get(epoch) === pseudonyms) continue
      out.push({ kind: 'e', field: 'groups', key: group, epoch, value: { keyCommitment, pseudonyms: pseudonymList(pseudonyms) } })
    }
    for (const epoch of p?.commitments.keys() ?? []) {
      if (!g.commitments.has(epoch)) out.push({ kind: 'e', field: 'groups', key: group, epoch, value: undefined })
    }
  }
  for (const [group, p] of prev) {
    if (next.has(group)) continue
    out.push({ kind: 'g', field: 'groups', key: group, value: undefined })
    for (const epoch of p.commitments.keys()) out.push({ kind: 'e', field: 'groups', key: group, epoch, value: undefined })
  }
}

// An import's row holds all of it but its grants and staged changes, which take a row each
type ImportHeader = Omit<ImportRegister, 'grants' | 'staged'> & {
  readonly hasGrants?: true
  readonly stagedCut?: string
  readonly stagedBy?: string
}
const NO_IMPORTS: ReadonlyMap<string, ImportRegister> = new Map()
const NO_ENTRIES: ReadonlyMap<string, never> = new Map<string, never>()

function importHeader(imp: ImportRegister): ImportHeader {
  const { grants, staged, ...rest } = imp
  return { ...rest, ...(grants !== undefined ? { hasGrants: true as const } : {}), ...(staged !== undefined ? { stagedCut: staged.viewRoot, stagedBy: staged.author } : {}) }
}

const grantRow = (g: DelegationGrant): Record<string, unknown> =>
  ({ role: g.role, ...(g.expiresAtMs !== undefined ? { expiresAtMs: g.expiresAtMs } : {}) })

function importRows(prev: ReadonlyMap<string, ImportRegister>, next: ReadonlyMap<string, ImportRegister>, out: RegisterRow[]): void {
  const field = 'imports'
  for (const [alias, i] of next) {
    const p = prev.get(alias)
    if (p === i) continue
    out.push({ kind: 'm', field, key: alias, value: importHeader(i) })
    // Grant maps are copied on write and share unchanged grants: O(entries) comparisons, O(changed) rows
    const pg = p?.grants ?? NO_ENTRIES
    const ng = i.grants ?? NO_ENTRIES
    if (pg !== ng) {
      for (const [entry, g] of ng) if (pg.get(entry) !== g) out.push({ kind: 'd', field, key: alias, entry, value: grantRow(g) })
      for (const entry of pg.keys()) if (!ng.has(entry)) out.push({ kind: 'd', field, key: alias, entry, value: undefined })
    }
    const ps = p?.staged?.changes ?? NO_ENTRIES
    const ns = i.staged?.changes ?? NO_ENTRIES
    if (ps !== ns) {
      for (const [entry, g] of ns) {
        if (ps.get(entry) !== g || !ps.has(entry)) out.push({ kind: 'p', field, key: alias, entry, value: g === null ? { removed: true } : { set: grantRow(g) } })
      }
      for (const entry of ps.keys()) if (!ns.has(entry)) out.push({ kind: 'p', field, key: alias, entry, value: undefined })
    }
  }
  for (const [alias, p] of prev) {
    if (next.has(alias)) continue
    out.push({ kind: 'm', field, key: alias, value: undefined })
    for (const entry of (p.grants ?? NO_ENTRIES).keys()) out.push({ kind: 'd', field, key: alias, entry, value: undefined })
    for (const entry of (p.staged?.changes ?? NO_ENTRIES).keys()) out.push({ kind: 'p', field, key: alias, entry, value: undefined })
  }
}

const recordOf = (r: AuthorityRegisters | null): Record<string, unknown> =>
  r === null ? {} : (r.toRecord() as unknown as Record<string, unknown>)

/**
 * The rows `next` holds that `prev` does not hold equally (`prev` null: every row of `next`).
 * Values are compared by reference, so a changed row is never missed and a row whose value was
 * rebuilt equal is written again unchanged. O(rows) reference comparisons, O(changed) values.
 */
export function registerRowChanges(prev: AuthorityRegisters | null, next: AuthorityRegisters): RegisterRow[] {
  const before = recordOf(prev)
  const after = recordOf(next)
  const out: RegisterRow[] = []
  for (const field of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const b = before[field]
    const a = after[field]
    if (field === 'groups') {
      groupRows((b ?? NO_GROUPS) as ReadonlyMap<string, GroupEpochRegister>, (a ?? NO_GROUPS) as ReadonlyMap<string, GroupEpochRegister>, out)
    } else if (field === 'imports') {
      importRows((b ?? NO_IMPORTS) as ReadonlyMap<string, ImportRegister>, (a ?? NO_IMPORTS) as ReadonlyMap<string, ImportRegister>, out)
    } else if (a instanceof Map || b instanceof Map) {
      const am = (a ?? new Map()) as ReadonlyMap<unknown, unknown>
      const bm = (b ?? new Map()) as ReadonlyMap<unknown, unknown>
      for (const [k, v] of am) {
        if (bm.get(k) !== v || !bm.has(k)) out.push({ kind: 'm', field, key: mapKey(field, k), value: v })
      }
      for (const k of bm.keys()) if (!am.has(k)) out.push({ kind: 'm', field, key: mapKey(field, k), value: undefined })
    } else if (a instanceof Set || b instanceof Set) {
      const as = (a ?? new Set()) as ReadonlySet<unknown>
      const bs = (b ?? new Set()) as ReadonlySet<unknown>
      for (const k of as) if (!bs.has(k)) out.push({ kind: 's', field, key: mapKey(field, k), value: true })
      for (const k of bs) if (!as.has(k)) out.push({ kind: 's', field, key: mapKey(field, k), value: undefined })
    } else if (a !== b || !(field in before)) {
      out.push({ kind: 'v', field, value: a })
    }
  }
  return out
}

/** A register row as a service stores it: with its place among its field's keys (`m`, `s`, `g`). */
export interface StoredRegisterRow {
  readonly row: RegisterRow
  readonly ordinal?: number
}

const ordered = (kind: RegisterRow['kind']): boolean => kind === 'm' || kind === 's' || kind === 'g'

/**
 * Where each key of each map and set register sits, so registers read back from stored rows
 * iterate as the replayed ones do (pending proposals and join requests give way oldest first).
 * A key keeps its ordinal while it stays; a new key takes the next one. A field whose keys were
 * reordered otherwise is written again whole, in its new order.
 */
export class RegisterRowOrder {
  readonly #fields = new Map<string, { next: number; readonly of: Map<string, number> }>()

  /** The order of rows a service stored (`StoredRegisterRow`). */
  static of(rows: Iterable<StoredRegisterRow>): RegisterRowOrder {
    const order = new RegisterRowOrder()
    for (const { row, ordinal } of rows) {
      if (!ordered(row.kind) || ordinal === undefined) continue
      const f = order.#field(row.field)
      f.of.set(row.key!, ordinal)
      f.next = Math.max(f.next, ordinal + 1)
    }
    return order
  }

  #field(field: string): { next: number; readonly of: Map<string, number> } {
    let f = this.#fields.get(field)
    if (f === undefined) {
      f = { next: 0, of: new Map() }
      this.#fields.set(field, f)
    }
    return f
  }

  clone(): RegisterRowOrder {
    const copy = new RegisterRowOrder()
    for (const [field, f] of this.#fields) {
      copy.#fields.set(field, { next: f.next, of: new Map(f.of) })
    }
    return copy
  }

  /** The rows to store for `changes` (`registerRowChanges(prev, next)`), with ordinals; this order moves to `next`. */
  place(next: AuthorityRegisters, changes: readonly RegisterRow[]): StoredRegisterRow[] {
    const after = recordOf(next)
    const out = new Map<string, RegisterRow>(changes.map(row => [registerRowPath(row), row]))
    for (const row of changes) if (ordered(row.kind) && row.value === undefined) this.#fields.get(row.field)?.of.delete(row.key!)
    const fields = new Set([...this.#fields.keys(), ...changes.filter(r => ordered(r.kind)).map(r => r.field)])
    for (const field of fields) {
      const value = after[field]
      const keys: string[] = value instanceof Map || value instanceof Set ? [...value.keys()].map(k => mapKey(field, k)) : []
      const f = this.#field(field)
      // In order: the keys already placed, in their placed order, then the new ones
      let last = -1
      let fresh = false
      let inOrder = true
      for (const k of keys) {
        const o = f.of.get(k)
        if (o === undefined) fresh = true
        else if (fresh || o <= last) inOrder = false
        else last = o
        if (!inOrder) break
      }
      if (inOrder) {
        for (const k of keys) if (!f.of.has(k)) f.of.set(k, f.next++)
        continue
      }
      f.of.clear()
      f.next = 0
      for (const k of keys) f.of.set(k, f.next++)
      // Every row of the field again, under its new ordinal
      for (const row of registerRowChanges(null, next)) {
        if (row.field === field && ordered(row.kind)) out.set(registerRowPath(row), row)
      }
    }
    return [...out.values()].map(row =>
      ordered(row.kind) && row.value !== undefined ? { row, ordinal: this.#fields.get(row.field)!.of.get(row.key!)! } : { row })
  }
}

/** Parse a row path (`registerRowPath`) back into its row, holding `value`. */
export function registerRowAt(path: string, value: unknown): RegisterRow {
  const parts = path.split('/').map(decodeURIComponent)
  const kind = parts[0] as RegisterRow['kind']
  switch (kind) {
    case 'v':
      if (parts.length === 2) return { kind, field: parts[1]!, value }
      break
    case 'g':
      if (parts.length === 2) return { kind, field: 'groups', key: parts[1]!, value }
      break
    case 'e':
      if (parts.length === 3 && /^[0-9]+$/u.test(parts[2]!)) return { kind, field: 'groups', key: parts[1]!, epoch: Number(parts[2]), value }
      break
    case 'm':
    case 's':
      if (parts.length === 3) return { kind, field: parts[1]!, key: parts[2]!, value }
      break
    case 'd':
    case 'p':
      if (parts.length === 3) return { kind, field: 'imports', key: parts[1]!, entry: parts[2]!, value }
      break
  }
  throw new Error(`AUTHORITY_REGISTER_ROW_INVALID:${path}`)
}

/** Registers from their stored rows (as `RegisterRowOrder.place` gave them), each field in its stored order. */
export function registersFromRows(rows: Iterable<StoredRegisterRow>): AuthorityRegisters {
  const record = new AuthorityRegisters().toRecord() as unknown as Record<string, unknown>
  const groups = new Map<string, GroupEpochRegister>()
  const group = (name: string): GroupEpochRegister => {
    let g = groups.get(name)
    if (g === undefined) {
      g = { currentEpoch: 0, minWriteEpoch: 1, startedMs: 0, commitments: new Map(), pseudonyms: new Map() }
      groups.set(name, g)
    }
    return g
  }
  const sorted = [...rows].sort((x, y) => (x.ordinal ?? -1) - (y.ordinal ?? -1))
  const epochs: RegisterRow[] = []
  const importEntries: RegisterRow[] = []
  for (const { row } of sorted) {
    if (row.value === undefined) continue
    switch (row.kind) {
      case 'v':
        record[row.field] = row.value
        break
      case 'g': {
        const g = group(row.key!)
        const head = row.value as { currentEpoch: number; minWriteEpoch: number; startedMs: number }
        g.currentEpoch = head.currentEpoch
        g.minWriteEpoch = head.minWriteEpoch
        g.startedMs = head.startedMs
        break
      }
      case 'e':
        epochs.push(row)
        break
      case 'd':
      case 'p':
        importEntries.push(row)
        break
      case 'm': {
        const m = record[row.field] instanceof Map ? (record[row.field] as Map<string, unknown>) : new Map<string, unknown>()
        m.set(row.key!, row.value)
        record[row.field] = m
        break
      }
      case 's': {
        const s = record[row.field] instanceof Set ? (record[row.field] as Set<string>) : new Set<string>()
        s.add(row.key!)
        record[row.field] = s
        break
      }
    }
  }
  // Each group's epochs in ascending order, as the registers hold them
  for (const row of epochs.sort((x, y) => x.epoch! - y.epoch!)) {
    const e = row.value as { keyCommitment: string; pseudonyms: readonly string[] | null }
    const g = group(row.key!)
    g.commitments.set(row.epoch!, e.keyCommitment)
    if (e.pseudonyms !== null) g.pseudonyms.set(row.epoch!, new Set(e.pseudonyms))
  }
  record['groups'] = groups
  if (record['imports'] instanceof Map) record['imports'] = importsFromRows(record['imports'] as Map<string, ImportHeader>, importEntries)
  return AuthorityRegisters.fromRecord(record as unknown as AuthorityRegistersRecord)
}

function importsFromRows(headers: ReadonlyMap<string, ImportHeader>, entries: readonly RegisterRow[]): Map<string, ImportRegister> {
  const cuts = new Map<string, Map<string, DelegationGrant>>()
  const staged = new Map<string, Map<string, DelegationGrant | null>>()
  const grantOf = (entry: string, v: { role: DelegationGrant['role']; expiresAtMs?: number }): DelegationGrant => ({
    ...(entry.startsWith('account:') ? { accountId: entry.slice('account:'.length) } : { deviceHex: entry }),
    role: v.role,
    ...(v.expiresAtMs !== undefined ? { expiresAtMs: v.expiresAtMs } : {}),
  })
  const of = <T>(m: Map<string, T>, alias: string, make: () => T): T => {
    let v = m.get(alias)
    if (v === undefined) m.set(alias, (v = make()))
    return v
  }
  // Grant order means nothing: read back in key order
  for (const row of [...entries].sort((x, y) => (x.entry! < y.entry! ? -1 : x.entry! > y.entry! ? 1 : 0))) {
    if (row.kind === 'd') {
      const v = row.value as { role: DelegationGrant['role']; expiresAtMs?: number }
      of(cuts, row.key!, () => new Map()).set(row.entry!, grantOf(row.entry!, v))
    } else {
      const v = row.value as { set?: { role: DelegationGrant['role']; expiresAtMs?: number }; removed?: true }
      of(staged, row.key!, () => new Map()).set(row.entry!, v.set !== undefined ? grantOf(row.entry!, v.set) : null)
    }
  }
  const out = new Map<string, ImportRegister>()
  for (const [alias, h] of headers) {
    const { hasGrants, stagedCut, stagedBy, ...rest } = h
    const grants = cuts.get(alias) ?? new Map<string, DelegationGrant>()
    out.set(alias, {
      ...rest,
      ...(hasGrants === true ? { grants } : {}),
      ...(stagedCut !== undefined ? { staged: { viewRoot: stagedCut, author: stagedBy!, changes: staged.get(alias) ?? new Map() } } : {}),
    })
  }
  return out
}

/** The registers and evaluation an authority index root was built from. */
export interface AuthorityIndexState {
  readonly root: string
  readonly registers: AuthorityRegisters
  readonly evaluation: ReferenceResult
}

const str = (t: DatalogTuple, i: number): string => (t[i]?.kind === 'string' ? (t[i] as { readonly value: string }).value : '')
const utf8Key = (t: DatalogTuple): string => `${str(t, 0)}\u0000${str(t, 1)}\u0000${str(t, 2)}`
// One subject, capability and target may hold under several grants: the entry lists each expiry
const untilOf = (t: DatalogTuple): number => (t[3]?.kind === 'int' ? Number(t[3].value) : -1)

function indexMutations(base: AuthorityIndexState | null, registers: AuthorityRegisters, evaluation: ReferenceResult): ProllyMutation[] {
  const out: ProllyMutation[] = []
  const caps = base === null ? { added: evaluation.query('subject_cap'), removed: [] } : evaluation.relationChanges('subject_cap', base.evaluation)
  // An entry is rewritten whole from the evaluation whenever any of its tuples changed
  const touched = new Map<string, readonly [string, string, string]>()
  for (const t of [...caps.removed, ...caps.added]) touched.set(utf8Key(t), [str(t, 0), str(t, 1), str(t, 2)])
  for (const [, [subject, cap, target]] of touched) {
    const key = subjectCapLookupKey(subject, cap, target)
    const untils = evaluation.lookup('subject_cap', 4, [0, 1, 2], [sv(subject), sv(cap), sv(target)]).map(untilOf).sort((a, b) => a - b)
    out.push(untils.length === 0 ? { type: 'delete', key } : { type: 'set', key, value: encodeKernelCbor({ until: untils }) })
  }
  for (const row of registerRowChanges(base?.registers ?? null, registers)) {
    const key = row.kind === 'e' ? groupEpochLookupKey(row.key!, row.epoch!) : utf8(`reg:${registerRowPath(row)}`)
    if (row.value === undefined) {
      out.push({ type: 'delete', key })
    } else if (row.kind === 'e') {
      const e = row.value as { keyCommitment: string; pseudonyms: readonly string[] | null }
      out.push({ type: 'set', key, value: encodeKernelCbor({ group: row.key!, epoch: row.epoch!, keyCommitment: e.keyCommitment, pseudonyms: [...(e.pseudonyms ?? [])].sort() }) })
    } else {
      out.push({ type: 'set', key, value: encodeKernelCbor(row.value) })
    }
  }
  return out
}

/**
 * The authority index of `registers` and their `evaluation`: from `base` (the state of an earlier
 * root) by the entries that changed, else built whole. Either way the root is the one a whole
 * build of the same registers gives (prolly trees are history independent).
 */
export async function commitAuthorityIndex(
  cas: ContentAddressedStore,
  base: AuthorityIndexState | null,
  registers: AuthorityRegisters,
  evaluation: ReferenceResult,
): Promise<AuthorityIndexState> {
  const usable = base !== null && base.root !== '' ? base : null
  const mutations = indexMutations(usable, registers, evaluation)
  const root = usable === null
    ? await buildProllyTree(cas, mutations.flatMap(m => (m.type === 'set' ? [{ key: m.key, value: m.value }] : [])), { keyMode: 'hash-keyed', domain: AUTHORITY_INDEX_DOMAIN })
    : await mutateProllyTree(cas, usable.root, mutations)
  return { root, registers, evaluation }
}
