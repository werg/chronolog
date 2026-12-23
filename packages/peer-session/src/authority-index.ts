/**
 * The registers of a log's authority as rows: what a service stores, and what stands under the root of the
 * authority's state (`authority-tree.ts`). A fact changes only the rows of what it changed, since a copy of
 * the registers shares the values it leaves alone (`clone`).
 */
import {
  AuthorityRegisters,
  type AuthorityRegistersRecord,
  type DelegationGrant,
  type GroupEpochRegister,
  type ImportRegister,
} from './datalog-authority.js'
import { keysChanged } from './layered-map.js'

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

/** A row's path: unique per row, `/`-free segments (the end of a store key). */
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
 * rebuilt equal is written again unchanged. From one state to the next it looks only at the keys that fact changed.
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
      for (const k of keysChanged(bm, am)) {
        if (!am.has(k)) { if (bm.has(k)) out.push({ kind: 'm', field, key: mapKey(field, k), value: undefined }) }
        else if (!bm.has(k) || bm.get(k) !== am.get(k)) out.push({ kind: 'm', field, key: mapKey(field, k), value: am.get(k) })
      }
    } else if (a instanceof Set || b instanceof Set) {
      const as = (a ?? new Set()) as ReadonlySet<unknown>
      const bs = (b ?? new Set()) as ReadonlySet<unknown>
      for (const k of keysChanged(bs, as)) {
        if (as.has(k) !== bs.has(k)) out.push({ kind: 's', field, key: mapKey(field, k), value: as.has(k) ? true : undefined })
      }
    } else if (a !== b || !(field in before)) {
      out.push({ kind: 'v', field, value: a })
    }
  }
  return out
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

/** Registers from their rows, which may come in any order: no rule goes by that of a map's keys. */
export function registersFromRows(rows: Iterable<RegisterRow>): AuthorityRegisters {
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
  const epochs: RegisterRow[] = []
  const importEntries: RegisterRow[] = []
  for (const row of rows) {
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
