import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'

import type { BodyLiteral, DatalogProgram } from './parser.js'
import { parseProgram } from './parser.js'
import type { StandardPresetName } from './presets.js'
import { STANDARD_PRESETS } from './presets.js'
import type { CheckResult, CostSchedule, EvaluatorHooks, GcStats, UsageVector } from './reference.js'
import {
  DEFAULT_COST_SCHEDULE,
  FuelExhaustedError,
  computeTotalFuel,
  createEmptyUsage,
} from './reference.js'
import type { AnalyzedProgram, ResolvedWindow } from './stratify.js'
import { analyzeProgram } from './stratify.js'
import type { DatalogTuple, DatalogValue } from './values.js'
import {
  compareOrderedValues,
  compareTuples,
  computeBucket,
  decodeValue,
  encodeValue,
  getRecordField,
  normalizeFloat,
  tupleKeyHex,
  vBool,
  vBytes,
  vFloat,
  vInt,
  vNull,
  vString,
  valuesEqual,
} from './values.js'

const MAX_I64 = 9_223_372_036_854_775_807n

/**
 * Standard stratified Datalog program corresponding 1:1 with the compiled Rust pure-WASM
 * authority jet (`packages/datalog/wasm/authority-jet.wasm` / `rust/authority-jet/src/lib.rs`).
 * Passes strict ingress-profile classification (`enforceIngressProfile: true`).
 */
export const STANDARD_JET_AUTHORITY_RULES = `
relation config(Key, Value) base proof_key(hash-keyed: Key);
relation grant(GrantHash, Issuer, Subject, Cap, Resource, From, Until) base proof_key(hash-keyed: GrantHash);
relation revoke(GrantHash, RevokedAt) base proof_key(hash-keyed: GrantHash);
relation implies(ParentCap, ChildCap) base;
relation statement_sig(StmtId, Contract, Epoch, Height, Signer) base;
relation committee(Contract, Epoch, Signer) base;
relation threshold(Contract, Epoch, Threshold) base proof_key(hash-keyed: Contract, Epoch);

relation active_revoke(GrantHash) derived proof_key(hash-keyed: GrantHash) ingress;
relation delegate_edge(Issuer, Delegatee, Resource) derived ingress;
relation can(Principal, Action, Resource) derived proof_key(hash-keyed: Principal, Action, Resource) ingress;
relation settled(StmtId, Contract, Epoch, Height) derived proof_key(hash-keyed: StmtId, Contract, Epoch, Height) ingress;

active_revoke(GrantHash) :-
  revoke(GrantHash, RevokedAt),
  config("eval_pos", Pos),
  RevokedAt <= Pos.

delegate_edge(Issuer, Subject, Resource) :-
  grant(GrantHash, Issuer, Subject, "delegate", Resource, From, Until),
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, Cap, Resource) :-
  grant(GrantHash, _Issuer, Subject, Cap, Resource, From, Until),
  Cap != "delegate",
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, ChildCap, Resource) :-
  can(Subject, ParentCap, Resource),
  implies(ParentCap, ChildCap).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, Resource).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, "*").

settled(StmtId, Contract, Epoch, Height) :-
  statement_sig(StmtId, Contract, Epoch, Height, _),
  threshold(Contract, Epoch, Thr),
  committee(Contract, Epoch, _),
  count(Signer : statement_sig(StmtId, Contract, Epoch, Height, Signer), committee(Contract, Epoch, Signer)) >= Thr.
`

/**
 * Rulesets a Worker-tier service may evaluate, by identifier, with the exact source bundled for
 * each. `standard-authority-jet` AND all 7 standard presets execute natively inside the pure-WASM
 * Rust authority jet (`authority-jet.wasm`). A program is accepted under an identifier only when
 * its source is the bundled source, so a modified ruleset can never borrow a standard name.
 */
export const BUNDLED_RULESET_SOURCES: ReadonlyMap<string, string> = new Map<string, string>([
  ['standard-authority-jet', STANDARD_JET_AUTHORITY_RULES],
  ...Object.entries(STANDARD_PRESETS),
])

/** Identifiers of the bundled rulesets (see `BUNDLED_RULESET_SOURCES`). */
export const JETTED_RULESET_IDS: ReadonlySet<string> = new Set(BUNDLED_RULESET_SOURCES.keys())

export type ExecutionTier = 'node' | 'worker'

export type UnsupportedWorkerReason = 'custom-ruleset' | 'predicate-program'

/**
 * Thrown loudly whenever Cloudflare Workers (`tier === 'worker'`) is asked to evaluate
 * a custom non-jetted ruleset or a `predicate(...)` WASM program (REDESIGN.md §5.2).
 */
export class UnsupportedRulesetOnWorkerError extends Error {
  readonly code = 'authority:unsupported_ruleset_on_worker' as const

  constructor(
    readonly reason: UnsupportedWorkerReason,
    message: string,
    readonly rulesetId?: string,
  ) {
    super(message)
    this.name = 'UnsupportedRulesetOnWorkerError'
  }
}

export interface WorkerRulesetGuardOptions {
  readonly tier?: ExecutionTier
  readonly rulesetId?: string
  readonly program?: string | DatalogProgram | AnalyzedProgram
  readonly usesPredicateProgram?: boolean
}

function bodyUsesPredicateProgram(body: readonly BodyLiteral[]): boolean {
  for (const lit of body) {
    if (lit.kind === 'builtin' && lit.name === 'predicate') return true
    if (lit.kind === 'aggregate' && bodyUsesPredicateProgram(lit.body)) return true
    if (lit.kind === 'rank' && lit.body !== undefined && bodyUsesPredicateProgram(lit.body)) return true
  }
  return false
}

function programUsesPredicateBuiltin(program: string | DatalogProgram | AnalyzedProgram): boolean {
  const ast: DatalogProgram =
    typeof program === 'string'
      ? parseProgram(program)
      : 'strata' in program
        ? program.program
        : program
  for (const rule of ast.rules) {
    if (bodyUsesPredicateProgram(rule.body)) return true
  }
  for (const chk of ast.checks) {
    if (bodyUsesPredicateProgram(chk.body)) return true
  }
  return false
}

/**
 * Enforces Cloudflare Workers loud failure: rejects custom non-jetted rulesets
 * and `predicate(...)` programs when `tier === 'worker'`.
 */
export function assertWorkerRulesetSupported(options: WorkerRulesetGuardOptions): void {
  if (options.tier !== 'worker') return

  if (options.usesPredicateProgram) {
    throw new UnsupportedRulesetOnWorkerError(
      'predicate-program',
      'Cloudflare Worker tier cannot execute dynamic predicate(...) programs; use a Node/native participant.',
      options.rulesetId,
    )
  }

  if (options.program !== undefined) {
    if (programUsesPredicateBuiltin(options.program)) {
      throw new UnsupportedRulesetOnWorkerError(
        'predicate-program',
        'Cloudflare Worker tier refuses rulesets containing predicate(...) calls; use a Node/native participant.',
        options.rulesetId,
      )
    }
    if (options.rulesetId === undefined || !JETTED_RULESET_IDS.has(options.rulesetId)) {
      throw new UnsupportedRulesetOnWorkerError(
        'custom-ruleset',
        `Cloudflare Worker tier refuses custom non-jetted ruleset${options.rulesetId ? ` '${options.rulesetId}'` : ''}; only statically bundled Ascent jets are supported on Workers.`,
        options.rulesetId,
      )
    }
    // The program must be the bundled source of the ruleset it names.
    const bundled = BUNDLED_RULESET_SOURCES.get(options.rulesetId)!
    // A parsed program carries no source to compare, so the Worker tier takes named rulesets as text.
    if (typeof options.program !== 'string' || options.program.trim() !== bundled.trim()) {
      throw new UnsupportedRulesetOnWorkerError(
        'custom-ruleset',
        `Cloudflare Worker tier refuses a program named '${options.rulesetId}' whose source differs from the bundled ruleset.`,
        options.rulesetId,
      )
    }
  } else if (options.rulesetId !== undefined && !JETTED_RULESET_IDS.has(options.rulesetId)) {
    throw new UnsupportedRulesetOnWorkerError(
      'custom-ruleset',
      `Cloudflare Worker tier refuses unsupported ruleset '${options.rulesetId}'; only statically bundled Ascent jets are supported on Workers.`,
      options.rulesetId,
    )
  }
}

// ---------------------------------------------------------------------------
// Wire format types & encoding / decoding
// ---------------------------------------------------------------------------

export interface JetGrantInput {
  readonly hash: string
  readonly issuer: string
  readonly subject: string
  readonly cap: string
  readonly resource: string
  readonly from: bigint | number
  readonly until: bigint | number
}

export interface JetRevokeInput {
  readonly grantHash: string
  readonly from: bigint | number
}

export interface JetImpliesInput {
  readonly parentCap: string
  readonly childCap: string
}

export interface JetStatementSigInput {
  readonly stmtId: string
  readonly contract: string
  readonly epoch: bigint | number
  readonly height: bigint | number
  readonly signer: string
}

export interface JetCommitteeInput {
  readonly contract: string
  readonly epoch: bigint | number
  readonly signer: string
}

export interface JetThresholdInput {
  readonly contract: string
  readonly epoch: bigint | number
  readonly threshold: bigint | number
}

export interface WasmJetInput {
  readonly grants?: readonly JetGrantInput[]
  readonly revokes?: readonly JetRevokeInput[]
  readonly implies?: readonly JetImpliesInput[]
  readonly statements?: readonly JetStatementSigInput[]
  readonly committees?: readonly JetCommitteeInput[]
  readonly thresholds?: readonly JetThresholdInput[]
  readonly recoveryFence?: bigint | number
  /** Evaluation position (`P\t<evalPos>`). Defaults to `i64::MAX`. */
  readonly evalPos?: bigint | number
  /** Explicit logical step budget (`B\t<budgetSteps>`). Overrides `maxFuel` when set. */
  readonly budgetSteps?: bigint | number
}

export interface WasmJetEvaluateOptions extends WorkerRulesetGuardOptions {
  /** Maximum logical fuel budget (converted to `budgetSteps = floor(maxFuel / schedule.sqlSteps)` if `input.budgetSteps` is unset). */
  readonly maxFuel?: number
  /** Custom integer CostSchedule (defaults to `DEFAULT_COST_SCHEDULE`). */
  readonly costSchedule?: CostSchedule
}

export interface WasmJetResult {
  readonly can: readonly DatalogTuple[]
  readonly settled: readonly DatalogTuple[]
  readonly steps: number
  readonly exhausted: boolean
  readonly usage: UsageVector
  readonly totalFuel: number
  /** Relation query interface matching `ReferenceResult` & `SqlDbspEvaluator` for `commitAuthorityToProlly`. */
  query(relation: string): readonly DatalogTuple[]
  contains(relation: string, tuple: DatalogTuple): boolean
  relationNames(): readonly string[]
}

export interface WasmJetPresetOptions extends WorkerRulesetGuardOptions {
  /** Host builtin hooks (`attests`, `derives`, `suiteCheck`) pre-resolved deterministically before calling WASM. */
  readonly hooks?: EvaluatorHooks
  /** Alias for `hooks`. */
  readonly builtins?: EvaluatorHooks
  /** Current clock reading (ms) for tumbling-window bucket GC (e.g. `fuelAndNotifications`). */
  readonly currentTime?: bigint
  /** Optional window overrides (predicate -> ResolvedWindow). */
  readonly windowOverrides?: Readonly<Record<string, ResolvedWindow>>
  /** Maximum logical fuel budget (converted to `budgetSteps = floor(maxFuel / schedule.sqlSteps)` if `budgetSteps` is unset). */
  readonly maxFuel?: number
  /** Explicit logical step budget (`B\t<budgetSteps>`). Overrides `maxFuel` when set. */
  readonly budgetSteps?: bigint | number
  /** Custom integer CostSchedule (defaults to `DEFAULT_COST_SCHEDULE`). */
  readonly costSchedule?: CostSchedule
  /** Optional pre-compiled `WebAssembly.Module` or raw WASM bytes. */
  readonly wasmModule?: WebAssembly.Module | Uint8Array | ArrayBuffer
}

export interface WasmJetPresetResult {
  readonly presetName: StandardPresetName
  readonly steps: number
  readonly exhausted: boolean
  readonly usage: UsageVector
  readonly totalFuel: number
  readonly checks: readonly CheckResult[]
  readonly allChecksPassed: boolean
  readonly gcStats: GcStats
  /** Relation query interface matching `ReferenceResult` & `SqlDbspEvaluator` for `commitAuthorityToProlly`. */
  query(relation: string): readonly DatalogTuple[]
  contains(relation: string, tuple: DatalogTuple): boolean
  relationNames(): readonly string[]
}

const F64_SCRATCH_BUF = new ArrayBuffer(8)
const F64_SCRATCH_VIEW = new DataView(F64_SCRATCH_BUF)
const F64_SCRATCH_BYTES = new Uint8Array(F64_SCRATCH_BUF)

function escapeWireStr(s: string): string {
  let needs = false
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 92 || c === 9 || c === 10 || c === 13) {
      needs = true
      break
    }
  }
  if (!needs) return s
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 92) out += '\\\\'
    else if (c === 9) out += '\\t'
    else if (c === 10) out += '\\n'
    else if (c === 13) out += '\\r'
    else out += s[i]!
  }
  return out
}

function unescapeWireStr(s: string): string {
  if (!s.includes('\\')) return s
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]!
    if (ch === '\\' && i + 1 < s.length) {
      const next = s[++i]!
      if (next === 't') out += '\t'
      else if (next === 'n') out += '\n'
      else if (next === 'r') out += '\r'
      else if (next === '\\') out += '\\'
      else out += `\\${next}`
    } else {
      out += ch
    }
  }
  return out
}

function encodePresetWireVal(v: DatalogValue): string {
  switch (v.kind) {
    case 'null':
      return 'n'
    case 'bool':
      return v.value ? 'b:1' : 'b:0'
    case 'int':
      return `i:${v.value.toString()}`
    case 'float': {
      const norm = normalizeFloat(v.value)
      if (Number.isNaN(norm)) return 'f:7ff8000000000000'
      F64_SCRATCH_VIEW.setFloat64(0, norm, false)
      return `f:${bytesToHex(F64_SCRATCH_BYTES)}`
    }
    case 'string':
      return `s:${escapeWireStr(v.value)}`
    case 'bytes':
      return `h:${bytesToHex(v.value)}`
    case 'record':
      return `r:${bytesToHex(encodeValue(v))}`
  }
}

function decodePresetWireVal(tok: string): DatalogValue {
  if (tok === 'n') return vNull()
  const colon = tok.indexOf(':')
  if (colon === -1) {
    throw new Error(`Invalid WASM jet preset wire value: ${tok}`)
  }
  const prefix = tok.slice(0, colon)
  const rest = tok.slice(colon + 1)
  switch (prefix) {
    case 'b':
      return vBool(rest === '1')
    case 'i':
      return vInt(BigInt(rest))
    case 'f': {
      const bytes = hexToBytes(rest)
      const val = new DataView(bytes.buffer, bytes.byteOffset, 8).getFloat64(0, false)
      return vFloat(val)
    }
    case 's':
      return vString(unescapeWireStr(rest))
    case 'h':
      return vBytes(hexToBytes(rest))
    case 'r':
      return decodeValue(hexToBytes(rest))
    default:
      throw new Error(`Unknown WASM jet preset wire value tag: ${prefix}`)
  }
}

const PRESET_INLINE_FACTS: Readonly<
  Partial<Record<StandardPresetName, Readonly<Record<string, readonly DatalogTuple[]>>>>
> = {
  attestedAdmission: {
    role_implies: [
      [vString('owner'), vString('admin')],
      [vString('admin'), vString('key-courier')],
      [vString('key-courier'), vString('writer')],
      [vString('writer'), vString('reader')],
    ],
    role_capability: [
      [vString('owner'), vString('admin')],
      [vString('admin'), vString('bind')],
      [vString('admin'), vString('admit')],
      [vString('key-courier'), vString('deliver_keys')],
      [vString('writer'), vString('write')],
      [vString('reader'), vString('read')],
    ],
  },
  openAdmission: {
    role_implies: [
      [vString('owner'), vString('admin')],
      [vString('admin'), vString('key-courier')],
      [vString('key-courier'), vString('writer')],
      [vString('writer'), vString('reader')],
    ],
    role_capability: [
      [vString('owner'), vString('admin')],
      [vString('admin'), vString('bind')],
      [vString('admin'), vString('admit')],
      [vString('key-courier'), vString('deliver_keys')],
      [vString('writer'), vString('write')],
      [vString('reader'), vString('read')],
    ],
  },
  multisigAdmission: {
    role_capability: [
      [vString('admin'), vString('bind')],
      [vString('admin'), vString('write')],
      [vString('admin'), vString('read')],
      [vString('writer'), vString('write')],
      [vString('writer'), vString('read')],
      [vString('reader'), vString('read')],
    ],
  },
}

const PRESET_DEFAULT_WINDOWS: Readonly<
  Partial<Record<StandardPresetName, Readonly<Record<string, ResolvedWindow>>>>
> = {
  fuelAndNotifications: {
    fuel_usage: { timeColumnIndex: 4, windowMs: 60_000n, retainBuckets: 0n },
    ingress_event: { timeColumnIndex: 2, windowMs: 60_000n, retainBuckets: 0n },
  },
}

function preparePresetBaseFacts(
  presetName: StandardPresetName,
  baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
  currentTime: bigint | undefined,
  windowOverrides: Readonly<Record<string, ResolvedWindow>> | undefined,
): {
  readonly normalizedBase: Map<string, DatalogTuple[]>
  readonly gcStats: GcStats
} {
  const merged = new Map<string, DatalogTuple[]>()
  const inline = PRESET_INLINE_FACTS[presetName]
  if (inline !== undefined) {
    for (const [rel, tuples] of Object.entries(inline)) {
      merged.set(rel, [...tuples])
    }
  }
  for (const [rel, tuples] of Object.entries(baseFacts)) {
    const list = merged.get(rel) ?? []
    for (const t of tuples) list.push(t)
    merged.set(rel, list)
  }

  const normalizedBase = new Map<string, DatalogTuple[]>()
  for (const [rel, tuples] of merged.entries()) {
    normalizedBase.set(rel, dedupeAndSort(tuples))
  }

  let expiredTuples = 0
  const activeBuckets: Record<string, bigint> = {}
  if (currentTime !== undefined) {
    const windowMap = new Map<string, ResolvedWindow>()
    const defaults = PRESET_DEFAULT_WINDOWS[presetName]
    if (defaults !== undefined) {
      for (const [rel, win] of Object.entries(defaults)) windowMap.set(rel, win)
    }
    if (presetName === 'fuelAndNotifications') {
      const configTuples = normalizedBase.get('config')
      if (configTuples !== undefined) {
        for (const tuple of configTuples) {
          if (tuple[0]?.kind === 'string' && tuple[0].value === 'ingress_window_ms' && tuple[1]?.kind === 'int' && tuple[1].value > 0n) {
            const cur = windowMap.get('ingress_event')
            if (cur !== undefined) {
              windowMap.set('ingress_event', { ...cur, windowMs: tuple[1].value })
            }
          }
        }
      }
    }
    if (windowOverrides !== undefined) {
      for (const [rel, win] of Object.entries(windowOverrides)) windowMap.set(rel, win)
    }
    for (const [rel, win] of windowMap.entries()) {
      const currentBucket = computeBucket(currentTime, win.windowMs)
      const minRetainedBucket = currentBucket - win.retainBuckets
      activeBuckets[rel] = currentBucket
      const tuples = normalizedBase.get(rel)
      if (tuples === undefined) continue
      const kept: DatalogTuple[] = []
      for (const tuple of tuples) {
        const tVal = tuple[win.timeColumnIndex]
        if (tVal?.kind === 'int' && computeBucket(tVal.value, win.windowMs) < minRetainedBucket) {
          expiredTuples += 1
        } else {
          kept.push(tuple)
        }
      }
      normalizedBase.set(rel, kept)
    }
  }

  return { normalizedBase, gcStats: { expiredTuples, activeBuckets } }
}

function resolvePresetHostBuiltins(
  presetName: StandardPresetName,
  facts: ReadonlyMap<string, readonly DatalogTuple[]>,
  hooks: EvaluatorHooks,
): Map<string, DatalogTuple[]> {
  const resolved = new Map<string, DatalogTuple[]>()

  if (presetName === 'attestedAdmission') {
    // 1. attests(Issuer, Payload) from join_attestation(_, _, Issuer, Payload, _, _, _)
    const joinAtts = facts.get('join_attestation') ?? []
    if (joinAtts.length > 0 && hooks.attests !== undefined) {
      const seen = new Set<string>()
      const attOk: DatalogTuple[] = []
      for (const t of joinAtts) {
        if (t.length !== 7) continue
        const pair: DatalogTuple = [t[2]!, t[3]!]
        const k = tupleKeyHex(pair)
        if (seen.has(k)) continue
        seen.add(k)
        if (hooks.attests(t[2]!, t[3]!, [])) {
          attOk.push(pair)
        }
      }
      if (attOk.length > 0) resolved.set('__attests', attOk)
    }

    // 2. suite_check(SuiteHash, "mls_exclude", Group, NewEpoch, Device, Payload)
    const removed = facts.get('member_removed') ?? []
    const rotated = facts.get('group_epoch_rotated') ?? []
    if (removed.length > 0 && rotated.length > 0 && hooks.suiteCheck !== undefined) {
      const seen = new Set<string>()
      const scOk: DatalogTuple[] = []
      const treekem = vString('treekem')
      const opTag = vString('mls_exclude')
      for (const rem of removed) {
        if (rem.length !== 3) continue
        for (const rot of rotated) {
          if (rot.length !== 4) continue
          if (!valuesEqual(rem[0]!, rot[0]!)) continue
          if (valuesEqual(rot[2]!, treekem)) continue
          if (compareOrderedValues(rot[1]!, rem[2]!) !== 1) continue
          const tuple: DatalogTuple = [rot[2]!, opTag, rem[0]!, rot[1]!, rem[1]!, rot[3]!]
          const k = tupleKeyHex(tuple)
          if (seen.has(k)) continue
          seen.add(k)
          if (hooks.suiteCheck(rot[2]!, [opTag, rem[0]!, rot[1]!, rem[1]!, rot[3]!])) {
            scOk.push(tuple)
          }
        }
      }
      if (scOk.length > 0) resolved.set('__suite_check', scOk)
    }

    // 3. field(AttestRec, "subject", "device") from device_attestation_record(_, _, AttestRec)
    const devRecs = facts.get('device_attestation_record') ?? []
    if (devRecs.length > 0) {
      const seen = new Set<string>()
      const fieldOk: DatalogTuple[] = []
      const deviceStr = vString('device')
      for (const t of devRecs) {
        if (t.length !== 3) continue
        const rec = t[2]!
        const k = tupleKeyHex([rec])
        if (seen.has(k)) continue
        seen.add(k)
        const fv = getRecordField(rec, 'subject')
        if (fv !== undefined && valuesEqual(fv, deviceStr)) {
          fieldOk.push([rec, vString('subject'), deviceStr])
        }
      }
      if (fieldOk.length > 0) resolved.set('__field', fieldOk)
    }
  } else if (presetName === 'publishingAndBuilders') {
    // derives(Drv, Tree) from claim(_, Drv, Tree)
    const claims = facts.get('claim') ?? []
    if (claims.length > 0 && hooks.derives !== undefined) {
      const seen = new Set<string>()
      const drvOk: DatalogTuple[] = []
      for (const t of claims) {
        if (t.length !== 3) continue
        const pair: DatalogTuple = [t[1]!, t[2]!]
        const k = tupleKeyHex(pair)
        if (seen.has(k)) continue
        seen.add(k)
        if (hooks.derives(t[1]!, t[2]!)) {
          drvOk.push(pair)
        }
      }
      if (drvOk.length > 0) resolved.set('__derives', drvOk)
    }
  } else if (presetName === 'paranoidAxes') {
    // field(AttestRec, "subject", "device") from owner_admin_attestation(_, AttestRec)
    const recs = facts.get('owner_admin_attestation') ?? []
    if (recs.length > 0) {
      const seen = new Set<string>()
      const fieldOk: DatalogTuple[] = []
      const deviceStr = vString('device')
      for (const t of recs) {
        if (t.length !== 2) continue
        const rec = t[1]!
        const k = tupleKeyHex([rec])
        if (seen.has(k)) continue
        seen.add(k)
        const fv = getRecordField(rec, 'subject')
        if (fv !== undefined && valuesEqual(fv, deviceStr)) {
          fieldOk.push([rec, vString('subject'), deviceStr])
        }
      }
      if (fieldOk.length > 0) resolved.set('__field', fieldOk)
    }
  }

  return resolved
}

function encodePresetWireInput(
  presetName: StandardPresetName,
  baseFacts: ReadonlyMap<string, readonly DatalogTuple[]>,
  hostBuiltinFacts: ReadonlyMap<string, readonly DatalogTuple[]>,
  effectiveBudgetSteps?: bigint,
): string {
  const lines: string[] = [`PRESET\t${presetName}`]
  if (effectiveBudgetSteps !== undefined) {
    lines.push(`B\t${effectiveBudgetSteps.toString()}`)
  }
  const emitMap = (m: ReadonlyMap<string, readonly DatalogTuple[]>, allowReserved: boolean) => {
    const keys = Array.from(m.keys()).sort()
    for (const rel of keys) {
      if (!allowReserved && rel.startsWith('__')) {
        throw new Error(`DATALOG_RESERVED_RELATION: baseFacts cannot supply internal host relation ${rel}`)
      }
      const safeRel = assertCleanWireField(rel, 'relation')
      for (const tuple of m.get(rel)!) {
        const parts = [`F`, safeRel]
        for (const v of tuple) parts.push(encodePresetWireVal(v))
        lines.push(parts.join('\t'))
      }
    }
  }
  emitMap(baseFacts, false)
  emitMap(hostBuiltinFacts, true)
  return `${lines.join('\n')}\n`
}

function parsePresetWasmOutput(raw: string): {
  readonly derived: Map<string, DatalogTuple[]>
  readonly checks: CheckResult[]
  readonly steps: number
  readonly exhausted: boolean
} {
  const derived = new Map<string, DatalogTuple[]>()
  const checks: CheckResult[] = []
  let steps = 0
  let exhausted = false
  let sawUsage = false

  const lines = raw.split('\n')
  for (const line of lines) {
    if (line.length === 0) continue
    if (line.startsWith('D\t')) {
      const parts = line.split('\t')
      const rel = parts[1]!
      const tuple: DatalogTuple = parts.slice(2).map(decodePresetWireVal)
      let list = derived.get(rel)
      if (list === undefined) {
        list = []
        derived.set(rel, list)
      }
      list.push(tuple)
    } else if (line.startsWith('CHECK\t')) {
      const parts = line.split('\t')
      if (parts.length >= 5) {
        const index = Number(parts[1]!)
        const mode = parts[2]! as 'if' | 'all' | 'reject'
        const passed = parts[3]! === '1'
        const label = unescapeWireStr(parts[4]!)
        checks.push({
          index,
          mode,
          passed,
          ...(label.length > 0 ? { label } : {}),
        })
      }
    } else if (line.startsWith('USAGE\t')) {
      const parts = line.split('\t')
      if (parts.length >= 3) {
        steps = Number(parts[1]!)
        exhausted = parts[2]! === '1'
        sawUsage = true
      }
    }
  }

  if (!sawUsage) {
    throw new Error('WASM authority jet returned preset output without USAGE line')
  }

  for (const [rel, tuples] of derived.entries()) {
    derived.set(rel, dedupeAndSort(tuples))
  }

  return { derived, checks, steps, exhausted }
}

function assertCleanWireField(field: string, label: string): string {
  if (field.includes('\t') || field.includes('\n') || field.includes('\r')) {
    throw new Error(`Invalid WASM jet wire field '${label}': must not contain tabs or newlines`)
  }
  return field
}

function toI64String(value: bigint | number): string {
  const b = typeof value === 'bigint' ? value : BigInt(Math.trunc(value))
  return b.toString()
}

/** Encodes a `WasmJetInput` into the deterministic tab/newline UTF-8 wire format expected by `authority-jet.wasm`. */
export function encodeWasmJetInput(
  input: WasmJetInput,
  effectiveBudgetSteps?: bigint,
): string {
  const lines: string[] = []
  if (input.evalPos !== undefined) {
    lines.push(`P\t${toI64String(input.evalPos)}`)
  }
  if (effectiveBudgetSteps !== undefined) {
    lines.push(`B\t${effectiveBudgetSteps.toString()}`)
  } else if (input.budgetSteps !== undefined) {
    lines.push(`B\t${toI64String(input.budgetSteps)}`)
  }
  if (input.recoveryFence !== undefined) {
    lines.push(`F\t${toI64String(input.recoveryFence)}`)
  }
  for (const g of input.grants ?? []) {
    lines.push(
      `G\t${assertCleanWireField(g.hash, 'grant.hash')}\t${assertCleanWireField(g.issuer, 'grant.issuer')}\t${assertCleanWireField(g.subject, 'grant.subject')}\t${assertCleanWireField(g.cap, 'grant.cap')}\t${assertCleanWireField(g.resource, 'grant.resource')}\t${toI64String(g.from)}\t${toI64String(g.until)}`,
    )
  }
  for (const r of input.revokes ?? []) {
    lines.push(`R\t${assertCleanWireField(r.grantHash, 'revoke.grantHash')}\t${toI64String(r.from)}`)
  }
  for (const d of input.implies ?? []) {
    lines.push(`D\t${assertCleanWireField(d.parentCap, 'implies.parentCap')}\t${assertCleanWireField(d.childCap, 'implies.childCap')}`)
  }
  for (const s of input.statements ?? []) {
    lines.push(
      `S\t${assertCleanWireField(s.stmtId, 'stmt.stmtId')}\t${assertCleanWireField(s.contract, 'stmt.contract')}\t${toI64String(s.epoch)}\t${toI64String(s.height)}\t${assertCleanWireField(s.signer, 'stmt.signer')}`,
    )
  }
  for (const c of input.committees ?? []) {
    lines.push(
      `C\t${assertCleanWireField(c.contract, 'committee.contract')}\t${toI64String(c.epoch)}\t${assertCleanWireField(c.signer, 'committee.signer')}`,
    )
  }
  for (const t of input.thresholds ?? []) {
    lines.push(
      `T\t${assertCleanWireField(t.contract, 'threshold.contract')}\t${toI64String(t.epoch)}\t${toI64String(t.threshold)}`,
    )
  }
  return lines.length === 0 ? '' : `${lines.join('\n')}\n`
}

/**
 * Converts a `WasmJetInput` into the exact base fact map consumed by `STANDARD_JET_AUTHORITY_RULES`
 * in the Reference Interpreter and SQL/DBSP+DRed evaluator.
 */
export function standardJetInputToFacts(input: WasmJetInput): Record<string, DatalogTuple[]> {
  const evalPos =
    input.evalPos === undefined
      ? MAX_I64
      : typeof input.evalPos === 'bigint'
        ? input.evalPos
        : BigInt(Math.trunc(input.evalPos))

  return {
    config: [[vString('eval_pos'), vInt(evalPos)]],
    grant: (input.grants ?? []).map(g => [
      vString(g.hash),
      vString(g.issuer),
      vString(g.subject),
      vString(g.cap),
      vString(g.resource),
      vInt(typeof g.from === 'bigint' ? g.from : BigInt(Math.trunc(g.from))),
      vInt(typeof g.until === 'bigint' ? g.until : BigInt(Math.trunc(g.until))),
    ]),
    revoke: (input.revokes ?? []).map(r => [
      vString(r.grantHash),
      vInt(typeof r.from === 'bigint' ? r.from : BigInt(Math.trunc(r.from))),
    ]),
    implies: (input.implies ?? []).map(d => [vString(d.parentCap), vString(d.childCap)]),
    statement_sig: (input.statements ?? []).map(s => [
      vString(s.stmtId),
      vString(s.contract),
      vInt(typeof s.epoch === 'bigint' ? s.epoch : BigInt(Math.trunc(s.epoch))),
      vInt(typeof s.height === 'bigint' ? s.height : BigInt(Math.trunc(s.height))),
      vString(s.signer),
    ]),
    committee: (input.committees ?? []).map(c => [
      vString(c.contract),
      vInt(typeof c.epoch === 'bigint' ? c.epoch : BigInt(Math.trunc(c.epoch))),
      vString(c.signer),
    ]),
    threshold: (input.thresholds ?? []).map(t => [
      vString(t.contract),
      vInt(typeof t.epoch === 'bigint' ? t.epoch : BigInt(Math.trunc(t.epoch))),
      vInt(typeof t.threshold === 'bigint' ? t.threshold : BigInt(Math.trunc(t.threshold))),
    ]),
  }
}

function dedupeAndSort(tuples: readonly DatalogTuple[]): DatalogTuple[] {
  const map = new Map<string, DatalogTuple>()
  for (const t of tuples) map.set(tupleKeyHex(t), t)
  return Array.from(map.values()).sort(compareTuples)
}

function parseWasmJetOutput(raw: string): {
  readonly can: DatalogTuple[]
  readonly canRawKeys: string[]
  readonly settled: DatalogTuple[]
  readonly steps: number
  readonly exhausted: boolean
} {
  const can: DatalogTuple[] = []
  const canRawKeys: string[] = []
  const settled: DatalogTuple[] = []
  let steps = 0
  let exhausted = false
  let sawUsage = false

  const len = raw.length
  let pos = 0
  while (pos < len) {
    let end = raw.indexOf('\n', pos)
    if (end === -1) end = len
    if (end > pos) {
      const c0 = raw.charCodeAt(pos)
      // 'C' => CAN\t<subj>\t<cap>\t<res>
      if (c0 === 67 && raw.startsWith('CAN\t', pos)) {
        const payloadStart = pos + 4
        const t1 = raw.indexOf('\t', payloadStart)
        if (t1 !== -1 && t1 < end) {
          const t2 = raw.indexOf('\t', t1 + 1)
          if (t2 !== -1 && t2 < end) {
            // Rust BTreeSet<(&str, &str, &str)> already emits strictly deduplicated UTF-8 sorted tuples,
            // and utf8Decoder({ fatal: true }) already validated UTF-8.
            can.push([
              { kind: 'string', value: raw.slice(payloadStart, t1) },
              { kind: 'string', value: raw.slice(t1 + 1, t2) },
              { kind: 'string', value: raw.slice(t2 + 1, end) },
            ])
            canRawKeys.push(raw.slice(payloadStart, end))
          }
        }
      } else if (c0 === 83 && raw.startsWith('SETTLED\t', pos)) {
        const p0 = pos + 8
        const t1 = raw.indexOf('\t', p0)
        const t2 = t1 !== -1 && t1 < end ? raw.indexOf('\t', t1 + 1) : -1
        const t3 = t2 !== -1 && t2 < end ? raw.indexOf('\t', t2 + 1) : -1
        if (t3 !== -1 && t3 < end) {
          settled.push([
            { kind: 'string', value: raw.slice(p0, t1) },
            { kind: 'string', value: raw.slice(t1 + 1, t2) },
            vInt(BigInt(raw.slice(t2 + 1, t3))),
            vInt(BigInt(raw.slice(t3 + 1, end))),
          ])
        }
      } else if (c0 === 85 && raw.startsWith('USAGE\t', pos)) {
        const p0 = pos + 6
        const t1 = raw.indexOf('\t', p0)
        if (t1 !== -1 && t1 < end) {
          steps = Number(raw.slice(p0, t1))
          exhausted = raw.slice(t1 + 1, end) === '1'
          sawUsage = true
        }
      }
    }
    pos = end + 1
  }

  if (!sawUsage) {
    throw new Error('WASM authority jet returned output without USAGE line')
  }

  return {
    can,
    canRawKeys,
    settled,
    steps,
    exhausted,
  }
}

// ---------------------------------------------------------------------------
// WASM Module Loading & Bridge Class
// ---------------------------------------------------------------------------

interface AuthorityJetExports {
  readonly memory: WebAssembly.Memory
  jet_alloc_input(len: number): number
  jet_evaluate(): number
  jet_output_ptr(): number
  jet_output_len(): number
}

let cachedDefaultModule: Promise<WebAssembly.Module> | null = null

/**
 * Loads and compiles `authority-jet.wasm`.
 * - On Cloudflare Workers: pass the pre-compiled `WebAssembly.Module` (zero filesystem access).
 * - On Node.js: omit `source` to load `packages/datalog/wasm/authority-jet.wasm` automatically.
 */
export async function loadAuthorityJetModule(
  source?: WebAssembly.Module | Uint8Array | ArrayBuffer,
): Promise<WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) {
    return source
  }
  if (source instanceof Uint8Array) {
    const copy = new Uint8Array(source.byteLength)
    copy.set(source)
    return WebAssembly.compile(copy)
  }
  if (source instanceof ArrayBuffer) {
    return WebAssembly.compile(source)
  }
  if (cachedDefaultModule === null) {
    cachedDefaultModule = (async () => {
      const proc = (globalThis as { process?: { getBuiltinModule?(name: string): unknown } }).process
      const fsMod = proc?.getBuiltinModule?.('node:fs') as { readonly readFileSync?: (p: string) => Uint8Array } | undefined
      const urlMod = proc?.getBuiltinModule?.('node:url') as { readonly fileURLToPath?: (u: URL) => string } | undefined
      if (!fsMod?.readFileSync || !urlMod?.fileURLToPath) {
        throw new Error('AUTHORITY_JET_WASM_SOURCE_REQUIRED: pass a pre-compiled WebAssembly.Module on non-Node runtimes')
      }
      const candidates = [
        new URL('../wasm/authority-jet.wasm', import.meta.url),
        new URL('./wasm/authority-jet.wasm', import.meta.url),
      ]
      let raw: Uint8Array | null = null
      let lastErr: unknown = null
      for (const candidate of candidates) {
        try {
          raw = fsMod.readFileSync(urlMod.fileURLToPath(candidate))
          break
        } catch (err) {
          lastErr = err
        }
      }
      if (raw === null) {
        cachedDefaultModule = null
        throw lastErr instanceof Error ? lastErr : new Error('AUTHORITY_JET_WASM_NOT_FOUND', { cause: lastErr })
      }
      const bytes = new Uint8Array(raw.byteLength)
      bytes.set(raw)
      const mod = await WebAssembly.compile(bytes)
      const imports = WebAssembly.Module.imports(mod)
      if (imports.length > 0) {
        cachedDefaultModule = null
        throw new Error(`authority-jet.wasm must be pure zero-import WASM, found ${imports.length} imports`)
      }
      return mod
    })().catch(err => {
      cachedDefaultModule = null
      throw err
    })
  }
  return cachedDefaultModule
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: true })

export class WasmAuthorityJet {
  private readonly instance: WebAssembly.Instance
  private readonly exports: AuthorityJetExports

  private constructor(instance: WebAssembly.Instance) {
    this.instance = instance
    const exp = instance.exports as unknown as Partial<AuthorityJetExports>
    if (
      !(exp.memory instanceof WebAssembly.Memory) ||
      typeof exp.jet_alloc_input !== 'function' ||
      typeof exp.jet_evaluate !== 'function' ||
      typeof exp.jet_output_ptr !== 'function' ||
      typeof exp.jet_output_len !== 'function'
    ) {
      throw new Error('WASM module does not export the authority-jet ABI')
    }
    this.exports = exp as AuthorityJetExports
  }

  static async create(
    source?: WebAssembly.Module | Uint8Array | ArrayBuffer,
  ): Promise<WasmAuthorityJet> {
    const mod = await loadAuthorityJetModule(source)
    const instance = await WebAssembly.instantiate(mod, {})
    return new WasmAuthorityJet(instance)
  }

  /** Creates a jet synchronously from a pre-compiled `WebAssembly.Module` (ideal for Cloudflare Workers). */
  static fromModule(module: WebAssembly.Module): WasmAuthorityJet {
    const imports = WebAssembly.Module.imports(module)
    if (imports.length > 0) {
      throw new Error(`authority-jet.wasm must be pure zero-import WASM, found ${imports.length} imports`)
    }
    const instance = new WebAssembly.Instance(module, {})
    return new WasmAuthorityJet(instance)
  }

  /** Current WebAssembly linear memory footprint in bytes (useful for Worker 128 MiB isolate budgeting). */
  get linearMemoryBytes(): number {
    return this.exports.memory.buffer.byteLength
  }

  evaluate(input: WasmJetInput, options: WasmJetEvaluateOptions = {}): WasmJetResult {
    // Enforce Cloudflare Workers loud failure before executing anything.
    assertWorkerRulesetSupported(options)

    const schedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    let effectiveBudgetSteps: bigint | undefined
    let effectiveMaxFuel: number | undefined

    if (input.budgetSteps !== undefined) {
      effectiveBudgetSteps =
        typeof input.budgetSteps === 'bigint'
          ? input.budgetSteps
          : BigInt(Math.trunc(input.budgetSteps))
      effectiveMaxFuel = Number(effectiveBudgetSteps) * schedule.sqlSteps
    } else if (options.maxFuel !== undefined) {
      effectiveMaxFuel = options.maxFuel
      const perStep = Math.max(1, schedule.sqlSteps)
      effectiveBudgetSteps = BigInt(Math.max(0, Math.floor(options.maxFuel / perStep)))
    }

    const wireStr = encodeWasmJetInput(input, effectiveBudgetSteps)
    const wireBytes = utf8(wireStr)

    const inPtr = this.exports.jet_alloc_input(wireBytes.length)
    // Re-read memory.buffer after allocation in case linear memory grew.
    const inView = new Uint8Array(this.exports.memory.buffer, inPtr, wireBytes.length)
    inView.set(wireBytes)

    const rc = this.exports.jet_evaluate()
    if (rc !== 0) {
      throw new Error(`authority-jet.wasm jet_evaluate() returned error code ${rc}`)
    }

    const outPtr = this.exports.jet_output_ptr()
    const outLen = this.exports.jet_output_len()
    const outView = new Uint8Array(this.exports.memory.buffer, outPtr, outLen)
    const outText = utf8Decoder.decode(outView)

    const parsed = parseWasmJetOutput(outText)
    const usage: UsageVector = {
      ...createEmptyUsage(),
      sqlSteps: parsed.steps,
    }
    const totalFuel = computeTotalFuel(usage, schedule)

    if (parsed.exhausted) {
      throw new FuelExhaustedError(
        usage,
        totalFuel,
        effectiveMaxFuel ?? parsed.steps * schedule.sqlSteps,
      )
    }

    // Snapshot input references cheaply so lazy relation materialization is immune to caller mutation.
    const snapshotInput: WasmJetInput = {
      ...(input.evalPos !== undefined ? { evalPos: input.evalPos } : {}),
      ...(input.grants !== undefined ? { grants: [...input.grants] } : {}),
      ...(input.revokes !== undefined ? { revokes: [...input.revokes] } : {}),
      ...(input.implies !== undefined ? { implies: [...input.implies] } : {}),
      ...(input.statements !== undefined ? { statements: [...input.statements] } : {}),
      ...(input.committees !== undefined ? { committees: [...input.committees] } : {}),
      ...(input.thresholds !== undefined ? { thresholds: [...input.thresholds] } : {}),
    }

    let canKeySet: Set<string> | null = null
    let relationMap: Map<string, readonly DatalogTuple[]> | null = null
    let keySets: Map<string, Set<string>> | null = null

    const ensureRelationMap = (): Map<string, readonly DatalogTuple[]> => {
      if (relationMap !== null) return relationMap
      // Build canonical relation map matching `STANDARD_JET_AUTHORITY_RULES` so
      // `commitAuthorityToProlly` produces bit-identical `authorityRoot`s across all 3 engines!
      const baseFacts = standardJetInputToFacts(snapshotInput)
      const evalPos =
        snapshotInput.evalPos === undefined
          ? MAX_I64
          : typeof snapshotInput.evalPos === 'bigint'
            ? snapshotInput.evalPos
            : BigInt(Math.trunc(snapshotInput.evalPos))

      const activeRevokes: DatalogTuple[] = []
      const activeRevokeSet = new Set<string>()
      for (const r of snapshotInput.revokes ?? []) {
        const rFrom = typeof r.from === 'bigint' ? r.from : BigInt(Math.trunc(r.from))
        if (rFrom <= evalPos) {
          activeRevokes.push([vString(r.grantHash)])
          activeRevokeSet.add(r.grantHash)
        }
      }

      const delegateEdges: DatalogTuple[] = []
      for (const g of snapshotInput.grants ?? []) {
        if (g.cap !== 'delegate') continue
        const gFrom = typeof g.from === 'bigint' ? g.from : BigInt(Math.trunc(g.from))
        const gUntil = typeof g.until === 'bigint' ? g.until : BigInt(Math.trunc(g.until))
        if (gFrom <= evalPos && evalPos < gUntil && !activeRevokeSet.has(g.hash)) {
          delegateEdges.push([vString(g.issuer), vString(g.subject), vString(g.resource)])
        }
      }

      const map = new Map<string, readonly DatalogTuple[]>()
      for (const [k, tuples] of Object.entries(baseFacts)) {
        map.set(k, dedupeAndSort(tuples))
      }
      map.set('active_revoke', dedupeAndSort(activeRevokes))
      map.set('delegate_edge', dedupeAndSort(delegateEdges))
      map.set('can', parsed.can)
      map.set('settled', parsed.settled)
      relationMap = map
      return map
    }

    const ensureKeySet = (relation: string): Set<string> | undefined => {
      if (keySets === null) keySets = new Map()
      let ks = keySets.get(relation)
      if (ks !== undefined) return ks
      const tuples = ensureRelationMap().get(relation)
      if (tuples === undefined) return undefined
      ks = new Set(tuples.map(t => tupleKeyHex(t)))
      keySets.set(relation, ks)
      return ks
    }

    return {
      can: parsed.can,
      settled: parsed.settled,
      steps: parsed.steps,
      exhausted: parsed.exhausted,
      usage,
      totalFuel,
      query(relation: string): readonly DatalogTuple[] {
        if (relation === 'can') return parsed.can
        if (relation === 'settled') return parsed.settled
        return ensureRelationMap().get(relation) ?? []
      },
      contains(relation: string, tuple: DatalogTuple): boolean {
        if (
          relation === 'can' &&
          tuple.length === 3 &&
          tuple[0]!.kind === 'string' &&
          tuple[1]!.kind === 'string' &&
          tuple[2]!.kind === 'string'
        ) {
          if (canKeySet === null) canKeySet = new Set(parsed.canRawKeys)
          return canKeySet.has(`${tuple[0]!.value}\t${tuple[1]!.value}\t${tuple[2]!.value}`)
        }
        return ensureKeySet(relation)?.has(tupleKeyHex(tuple)) ?? false
      },
      relationNames(): readonly string[] {
        const map = ensureRelationMap()
        return Array.from(map.entries())
          .filter(([, tuples]) => tuples.length > 0)
          .map(([name]) => name)
          .sort()
      },
    }
  }

  /**
   * Evaluates any of the 7 standard Chronolog authority presets natively inside
   * `authority-jet.wasm` with deterministic host-builtin pre-resolution, tumbling-window GC,
   * fuel budget enforcement, and Cloudflare Worker tier loud-failure enforcement.
   */
  evaluatePreset(
    presetName: StandardPresetName,
    baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    options: WasmJetPresetOptions = {},
  ): WasmJetPresetResult {
    // Enforce Cloudflare Workers loud failure before executing anything.
    assertWorkerRulesetSupported({
      ...options,
      rulesetId: options.rulesetId ?? presetName,
    })

    if (!Object.prototype.hasOwnProperty.call(STANDARD_PRESETS, presetName)) {
      throw new Error(`Unsupported standard preset for WASM jet: '${String(presetName)}'`)
    }

    const schedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    let effectiveBudgetSteps: bigint | undefined
    let effectiveMaxFuel: number | undefined
    if (options.budgetSteps !== undefined) {
      effectiveBudgetSteps =
        typeof options.budgetSteps === 'bigint'
          ? options.budgetSteps
          : BigInt(Math.trunc(options.budgetSteps))
      effectiveMaxFuel = Number(effectiveBudgetSteps) * schedule.sqlSteps
    } else if (options.maxFuel !== undefined) {
      effectiveMaxFuel = options.maxFuel
      const perStep = Math.max(1, schedule.sqlSteps)
      effectiveBudgetSteps = BigInt(Math.max(0, Math.floor(options.maxFuel / perStep)))
    }

    const { normalizedBase, gcStats } = preparePresetBaseFacts(
      presetName,
      baseFacts,
      options.currentTime,
      options.windowOverrides,
    )
    const hooks = options.hooks ?? options.builtins ?? {}
    const hostBuiltins = resolvePresetHostBuiltins(presetName, normalizedBase, hooks)

    const wireStr = encodePresetWireInput(presetName, normalizedBase, hostBuiltins, effectiveBudgetSteps)
    const wireBytes = utf8(wireStr)

    const inPtr = this.exports.jet_alloc_input(wireBytes.length)
    const inView = new Uint8Array(this.exports.memory.buffer, inPtr, wireBytes.length)
    inView.set(wireBytes)

    const rc = this.exports.jet_evaluate()
    if (rc !== 0) {
      throw new Error(`authority-jet.wasm jet_evaluate() returned error code ${rc} for preset '${presetName}'`)
    }

    const outPtr = this.exports.jet_output_ptr()
    const outLen = this.exports.jet_output_len()
    const outView = new Uint8Array(this.exports.memory.buffer, outPtr, outLen)
    const outText = utf8Decoder.decode(outView)

    const parsed = parsePresetWasmOutput(outText)
    const usage: UsageVector = {
      ...createEmptyUsage(),
      sqlSteps: parsed.steps,
    }
    const totalFuel = computeTotalFuel(usage, schedule)

    if (parsed.exhausted) {
      throw new FuelExhaustedError(
        usage,
        totalFuel,
        effectiveMaxFuel ?? parsed.steps * schedule.sqlSteps,
      )
    }

    const relationMap = new Map<string, readonly DatalogTuple[]>()
    for (const [rel, tuples] of normalizedBase.entries()) {
      relationMap.set(rel, tuples)
    }
    for (const [rel, tuples] of parsed.derived.entries()) {
      const existing = relationMap.get(rel)
      relationMap.set(rel, existing !== undefined ? dedupeAndSort([...existing, ...tuples]) : tuples)
    }

    const keySets = new Map<string, Set<string>>()
    const getKeySet = (relation: string): Set<string> | undefined => {
      let ks = keySets.get(relation)
      if (ks !== undefined) return ks
      const tuples = relationMap.get(relation)
      if (tuples === undefined) return undefined
      ks = new Set(tuples.map(t => tupleKeyHex(t)))
      keySets.set(relation, ks)
      return ks
    }

    return {
      presetName,
      steps: parsed.steps,
      exhausted: parsed.exhausted,
      usage,
      totalFuel,
      checks: parsed.checks,
      allChecksPassed: parsed.checks.every(c => c.passed),
      gcStats,
      query(relation: string): readonly DatalogTuple[] {
        return relationMap.get(relation) ?? []
      },
      contains(relation: string, tuple: DatalogTuple): boolean {
        return getKeySet(relation)?.has(tupleKeyHex(tuple)) ?? false
      },
      relationNames(): readonly string[] {
        return Array.from(relationMap.entries())
          .filter(([, tuples]) => tuples.length > 0)
          .map(([name]) => name)
          .sort()
      },
    }
  }
}

/**
 * One-shot helper: loads `authority-jet.wasm` (or uses provided module/bytes)
 * and evaluates `input`.
 */
export async function evaluateWasmAuthorityJet(
  input: WasmJetInput,
  options: WasmJetEvaluateOptions & {
    readonly wasmModule?: WebAssembly.Module | Uint8Array | ArrayBuffer
  } = {},
): Promise<WasmJetResult> {
  assertWorkerRulesetSupported(options)
  const jet = await WasmAuthorityJet.create(options.wasmModule)
  return jet.evaluate(input, options)
}

/**
 * One-shot helper: evaluates any of the 7 standard Chronolog authority presets
 * natively inside `authority-jet.wasm`, enforcing `assertWorkerRulesetSupported`
 * when `options.tier === 'worker'`.
 */
export async function evaluatePresetWithWasmJet(
  presetName: StandardPresetName,
  baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
  options: WasmJetPresetOptions = {},
): Promise<WasmJetPresetResult> {
  assertWorkerRulesetSupported({
    ...options,
    rulesetId: options.rulesetId ?? presetName,
  })
  const jet = await WasmAuthorityJet.create(options.wasmModule)
  return jet.evaluatePreset(presetName, baseFacts, options)
}

/**
 * Helper to pre-analyze `STANDARD_JET_AUTHORITY_RULES` under strict ingress-profile verification.
 */
export function getStandardJetAnalyzedProgram(): AnalyzedProgram {
  return analyzeProgram(parseProgram(STANDARD_JET_AUTHORITY_RULES), {
    enforceIngressProfile: true,
  })
}
