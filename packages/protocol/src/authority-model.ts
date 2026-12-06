import { authorityHash, utf8, canonicalJson } from './authority-primitives.js'
import type { JsonValue } from './v2.js'
import { selectRequestAttempts } from './request-selection.js'
import {
  AUTHORITY_CHANNEL_RE,
  AUTHORITY_NONCE_HEX,
  CAPABILITY_NAME_RE,
  HASH_HEX,
  MAX_DELEGATION_DEPTH,
  SIGNING_PUBLIC_KEY_HEX,
  WRAP_KEY_HEX,
} from './standard-constants.js'

export const AUTHORITY_TOPIC = '$authority'
export const MAX_AUTHORITY_DELEGATION_DEPTH = MAX_DELEGATION_DEPTH
const HASH = HASH_HEX, SIGNER = SIGNING_PUBLIC_KEY_HEX, WRAP = WRAP_KEY_HEX
const NAME = CAPABILITY_NAME_RE, NONCE = AUTHORITY_NONCE_HEX
const invalid = (): never => { throw new Error('AUTHORITY_INVALID') }
function record(v: unknown): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return invalid()
  return v as Record<string, unknown>
}
function fields(v: Record<string, unknown>, names: readonly string[]): void {
  if (Object.keys(v).length !== names.length || names.some(n => !Object.hasOwn(v, n))) invalid()
}
function sorted(raw: unknown, pattern: RegExp, limit: number, minimum = 0): string[] {
  if (!Array.isArray(raw) || raw.length < minimum || raw.length > limit || raw.some((v, i) => typeof v !== 'string' || !pattern.test(v) || (i > 0 && raw[i - 1] >= v))) return invalid()
  return [...raw as string[]]
}

export interface AuthorityControllers { readonly controllers: readonly string[]; readonly threshold: number }
export interface AuthorityPolicy extends AuthorityControllers { readonly format: 'chronolog-authority/v1' }
export type AuthorityAudience = 'any' | 'self' | readonly string[]
export interface AuthorityOutboxRight {
  readonly channel: string
  readonly sources: AuthorityAudience
  readonly destinations: AuthorityAudience
}
export interface AuthorityDeviceGrant {
  /** Home-scoped browser identity. Association is approved by the source quorum. */
  readonly device?: string
  readonly nonce: string
  readonly publicKey: string
  readonly wrapKey: string
  readonly capabilities: readonly string[]
  readonly audiences: AuthorityAudience
  readonly outbox: readonly AuthorityOutboxRight[]
}
export interface AuthorityDelegateGrant {
  readonly nonce: string
  readonly delegateLogId: string
  readonly delegateCapability: string
  readonly capabilities: readonly string[]
  readonly audiences: AuthorityAudience
  /** Optional remaining re-delegation depth (1..=MAX_AUTHORITY_DELEGATION_DEPTH). Omitted means 0 (leaf delegate: devices only). */
  readonly maxDepth?: number
}
export type AuthorityCommand =
  | { readonly action: 'setRecovery'; readonly epoch: string; readonly nonce: string; readonly key: string | null }
  | { readonly action: 'recoverController'; readonly epoch: string; readonly enrollment: string; readonly publicKey: string; readonly wrapKey: string }
  | { readonly action: 'linkDevice'; readonly epoch: string; readonly parent: string; readonly target: string; readonly publicKey: string; readonly wrapKey: string }
  | { readonly action: 'issue'; readonly epoch: string; readonly grant: AuthorityDeviceGrant }
  | { readonly action: 'delegate'; readonly epoch: string; readonly delegation: AuthorityDelegateGrant }
  | { readonly action: 'retireDevice' | 'retireController'; readonly epoch: string; readonly device: string }
  | { readonly action: 'revoke'; readonly epoch: string; readonly generation: string }
  | { readonly action: 'rotate'; readonly epoch: string; readonly nonce: string; readonly policy: AuthorityControllers; readonly carry: readonly string[] }
export interface AuthorityEndorsement { readonly command: 'endorse'; readonly arguments: { readonly command: AuthorityCommand } }

function controllers(raw: unknown): AuthorityControllers {
  const p = record(raw); fields(p, ['controllers', 'threshold'])
  const keys = sorted(p.controllers, SIGNER, 16, 1)
  if (typeof p.threshold !== 'number' || !Number.isInteger(p.threshold) || p.threshold < 1 || p.threshold > keys.length) return invalid()
  return { controllers: keys, threshold: p.threshold }
}
export function normalizeAuthorityPolicy(raw: unknown): AuthorityPolicy {
  const p = record(raw); fields(p, ['format', 'controllers', 'threshold'])
  if (p.format !== 'chronolog-authority/v1') return invalid()
  return { format: p.format, ...controllers({ controllers: p.controllers, threshold: p.threshold }) }
}
function audience(raw: unknown): AuthorityAudience { return raw === 'any' || raw === 'self' ? raw : sorted(raw, HASH, 64, 1) }
function deviceGrant(raw: unknown): AuthorityDeviceGrant {
  const g = record(raw); fields(g, [...(g.device === undefined ? [] : ['device']), 'nonce', 'publicKey', 'wrapKey', 'capabilities', 'audiences', 'outbox'])
  if (typeof g.nonce !== 'string' || !NONCE.test(g.nonce) || typeof g.publicKey !== 'string' || !SIGNER.test(g.publicKey) ||
      typeof g.wrapKey !== 'string' || !WRAP.test(g.wrapKey) || !Array.isArray(g.outbox) || g.outbox.length > 32) return invalid()
  const outbox = g.outbox.map(raw => {
    const r = record(raw); fields(r, ['channel', 'sources', 'destinations'])
    if (typeof r.channel !== 'string' || !AUTHORITY_CHANNEL_RE.test(r.channel)) return invalid()
    return { channel: r.channel, sources: audience(r.sources), destinations: audience(r.destinations) }
  })
  if (g.device !== undefined && (typeof g.device !== 'string' || !SIGNER.test(g.device))) return invalid()
  if (outbox.some((r,i) => i > 0 && outbox[i-1]!.channel >= r.channel)) return invalid()
  return { ...(g.device === undefined ? {} : {device: g.device}), nonce: g.nonce, publicKey: g.publicKey, wrapKey: g.wrapKey, capabilities: sorted(g.capabilities, NAME, 32, 1), audiences: audience(g.audiences), outbox }
}
function delegateGrant(raw: unknown): AuthorityDelegateGrant {
  const d = record(raw)
  const allowed = d.maxDepth === undefined
    ? ['nonce', 'delegateLogId', 'delegateCapability', 'capabilities', 'audiences']
    : ['nonce', 'delegateLogId', 'delegateCapability', 'capabilities', 'audiences', 'maxDepth']
  fields(d, allowed)
  if (typeof d.nonce !== 'string' || !NONCE.test(d.nonce) || typeof d.delegateLogId !== 'string' || !HASH.test(d.delegateLogId) ||
      typeof d.delegateCapability !== 'string' || !NAME.test(d.delegateCapability)) return invalid()
  if (d.maxDepth !== undefined && (typeof d.maxDepth !== 'number' || !Number.isInteger(d.maxDepth) || d.maxDepth < 1 || d.maxDepth > MAX_AUTHORITY_DELEGATION_DEPTH)) {
    return invalid()
  }
  return {
    nonce: d.nonce,
    delegateLogId: d.delegateLogId,
    delegateCapability: d.delegateCapability,
    capabilities: sorted(d.capabilities, NAME, 32, 1),
    audiences: audience(d.audiences),
    ...(d.maxDepth !== undefined ? { maxDepth: d.maxDepth } : {}),
  }
}
function normalizeCommand(raw: unknown): AuthorityCommand {
  const c = record(raw)
  if (typeof c.epoch !== 'string' || (c.epoch !== 'root' && !HASH.test(c.epoch))) return invalid()
  if (c.action === 'setRecovery') {
    fields(c, ['action', 'epoch', 'nonce', 'key'])
    if (typeof c.nonce !== 'string' || !NONCE.test(c.nonce) || !(c.key === null || typeof c.key === 'string' && SIGNER.test(c.key))) return invalid()
    return { action: c.action, epoch: c.epoch, nonce: c.nonce, key: c.key }
  }
  if (c.action === 'recoverController' || c.action === 'linkDevice') {
    const {epoch, publicKey, wrapKey} = c
    if (typeof publicKey !== 'string' || !SIGNER.test(publicKey) || typeof wrapKey !== 'string' || !WRAP.test(wrapKey)) return invalid()
    if (c.action === 'recoverController') {
      fields(c, ['action', 'epoch', 'enrollment', 'publicKey', 'wrapKey'])
      if (typeof c.enrollment !== 'string' || !HASH.test(c.enrollment)) return invalid()
      return {action:c.action, epoch, enrollment:c.enrollment, publicKey, wrapKey}
    }
    fields(c, ['action', 'epoch', 'parent', 'target', 'publicKey', 'wrapKey'])
    if (typeof c.parent !== 'string' || !HASH.test(c.parent) || typeof c.target !== 'string' || !HASH.test(c.target)) return invalid()
    return {action:c.action, epoch, parent:c.parent, target:c.target, publicKey, wrapKey}
  }
  if (c.action === 'retireDevice' || c.action === 'retireController') { fields(c, ['action', 'epoch', 'device']); if (typeof c.device !== 'string' || !SIGNER.test(c.device)) return invalid(); return {action:c.action,epoch:c.epoch,device:c.device} }
  if (c.action === 'issue') { fields(c, ['action', 'epoch', 'grant']); return { action: c.action, epoch: c.epoch, grant: deviceGrant(c.grant) } }
  if (c.action === 'delegate') { fields(c, ['action', 'epoch', 'delegation']); return { action: c.action, epoch: c.epoch, delegation: delegateGrant(c.delegation) } }
  if (c.action === 'revoke') {
    fields(c, ['action', 'epoch', 'generation'])
    if (typeof c.generation !== 'string' || !HASH.test(c.generation)) return invalid()
    return { action: c.action, epoch: c.epoch, generation: c.generation }
  }
  if (c.action === 'rotate') {
    fields(c, ['action', 'epoch', 'nonce', 'policy', 'carry'])
    if (typeof c.nonce !== 'string' || !NONCE.test(c.nonce)) return invalid()
    return { action: c.action, epoch: c.epoch, nonce: c.nonce, policy: controllers(c.policy), carry: sorted(c.carry, HASH, 512) }
  }
  return invalid()
}
/** Leaves room for the operation core and endorsement wrapper within the wire budget. */
export const MAX_AUTHORITY_COMMAND_BYTES = 48 * 1024
export function normalizeAuthorityCommand(raw: unknown): AuthorityCommand {
  const command = normalizeCommand(raw)
  try {
    if (utf8(canonicalJson({ command: 'endorse', arguments: { command } } as unknown as JsonValue)).length > MAX_AUTHORITY_COMMAND_BYTES) return invalid()
  } catch { return invalid() }
  return command
}
export function authorityCommandId(source: string, command: AuthorityCommand): string {
  if (!HASH.test(source)) return invalid()
  return authorityHash([source, normalizeAuthorityCommand(command)] as unknown as JsonValue)
}

export interface AuthorityEpoch extends AuthorityControllers { readonly parent: string | null; readonly carry: readonly string[] }
export interface AuthorityState {
  readonly recovery?: { readonly epoch: string; readonly enrollment: string; readonly key: string } | null
  readonly epochs: Readonly<Record<string, AuthorityEpoch>>
  readonly successors: Readonly<Record<string, readonly string[]>>
  readonly votes: Readonly<Record<string, readonly string[]>>
  readonly grants: Readonly<Record<string, { readonly epoch: string; readonly grant: AuthorityDeviceGrant; readonly parent?: string }>>
  readonly delegations?: Readonly<Record<string, { readonly epoch: string; readonly delegation: AuthorityDelegateGrant }>>
  readonly retiredDevices?: Readonly<Record<string, true>>
  readonly revoked: Readonly<Record<string, readonly string[]>>
}
export function initialAuthorityState(policy: AuthorityPolicy): AuthorityState {
  const p = normalizeAuthorityPolicy(policy)
  return { epochs: { root: { controllers: p.controllers, threshold: p.threshold, parent: null, carry: [] } }, successors: {}, votes: {}, grants: {}, revoked: {} }
}

export function authorityContributor(state: AuthorityState, command: AuthorityCommand, author: string): boolean {
  if (state.epochs[command.epoch]?.controllers.includes(author)) return true
  if (command.action === 'linkDevice') return state.grants[command.parent]?.grant.publicKey === author
  return command.action === 'recoverController' && state.recovery?.epoch === command.epoch &&
    state.recovery.enrollment === command.enrollment && state.recovery.key === author
}

function liveCarry(state: AuthorityState): string[] {
  return [...Object.keys(state.grants).filter(g => authorityGrant(state,g)),
    ...Object.keys(state.delegations ?? {}).filter(g => authorityDelegation(state,g))].sort()
}

/** Pure authority transition shared by the pinned interpretation and qualified proof adapters. */
export function endorseAuthority(state: AuthorityState, source: string, author: string, raw: AuthorityCommand): { readonly state: AuthorityState; readonly accepted: boolean; readonly code: string | null } {
  const reject = (code: string) => ({ state, accepted: false, code })
  let command: AuthorityCommand
  try { command = normalizeAuthorityCommand(raw) } catch { return reject('authority:invalid') }
  const epoch = state.epochs[command.epoch]
  const chain = authorityEpochChain(state)
  if (command.action === 'recoverController' || command.action === 'linkDevice') {
    if (!epoch || chain?.at(-1) !== command.epoch || state.retiredDevices?.[command.publicKey]) return reject('authority:inactive_device')
    if (command.action === 'recoverController') {
      const kit = state.recovery
      if (epoch.threshold !== 1 || kit?.epoch !== command.epoch || kit.key !== author || kit.enrollment !== command.enrollment)
        return reject('authority:recovery_unavailable')
    } else {
      const parent = authorityGrant(state, command.parent)
      if (parent?.publicKey !== author || !parent.capabilities.includes('link-device') || !authorityAudienceMatches(parent.audiences,source,source))
        return reject('authority:device_grant_required')
    }
    const id = authorityCommandId(source, command)
    if (state.grants[id]) return reject('authority:command_complete')
    const recovered = command.action === 'recoverController'
    const grant: AuthorityDeviceGrant = {nonce:id.slice(0,32), publicKey:command.publicKey, wrapKey:command.wrapKey,
      device:recovered ? command.publicKey : author, capabilities:recovered ? ['link-device','member'] : ['member'],
      audiences:command.action === 'linkDevice' ? [command.target] : 'self', outbox:[]}
    if (command.action === 'recoverController') {
      if (epoch.controllers.includes(command.publicKey)) return reject('authority:already_controller')
      if (epoch.controllers.length >= 16) return reject('authority:controller_limit')
      const carry = liveCarry(state)
      const policy = {controllers:[...epoch.controllers,command.publicKey].sort(),threshold:1,parent:command.epoch,carry}
      return {accepted:true,code:null,state:{...state,
        epochs:{...state.epochs,[id]:policy},successors:{...state.successors,[command.epoch]:[id]},
        recovery:{...state.recovery!,epoch:id},
        grants:{...state.grants,[id]:{epoch:id,grant:{...grant,capabilities:['home:owner','link-device','member']}}}}}
    }
    return {accepted:true, code:null, state:{...state, grants:{...state.grants, [id]:{epoch:command.epoch, grant,parent:command.parent}}}}
  }
  if (!epoch?.controllers.includes(author)) return reject('authority:controller_required')
  if (command.action === 'retireController' && (!epoch.controllers.includes(command.device) || epoch.controllers.length <= epoch.threshold))
    return reject('authority:insufficient_remaining_controllers')
  if (command.action === 'setRecovery' && epoch.threshold !== 1) return reject('authority:recovery_quorum')
  if (command.action !== 'rotate' && chain?.at(-1) !== command.epoch) return reject('authority:inactive_epoch')
  const id = authorityCommandId(source, command), previous = state.votes[id] ?? []
  if (previous.includes(author)) return reject('authority:duplicate_endorsement')
  if (previous.length >= epoch.threshold) return reject('authority:command_complete')
  const votes = [...previous, author].sort()
  const next = { ...state, votes: { ...state.votes, [id]: votes } }
  if (votes.length === epoch.threshold) {
    if (command.action === 'setRecovery') next.recovery = command.key ? { epoch: command.epoch, enrollment: id, key: command.key } : null
    if (command.action === 'retireController') {
      const controllers = epoch.controllers.filter(key => key !== command.device)
      next.epochs = {...state.epochs,[id]:{controllers,threshold:epoch.threshold,parent:command.epoch,carry:liveCarry(state)}}
      next.successors = {...state.successors,[command.epoch]:[id]}
      if (state.recovery?.epoch === command.epoch) next.recovery = {...state.recovery,epoch:id}
    }
    if (command.action === 'retireDevice' || command.action === 'retireController') next.retiredDevices = {...state.retiredDevices, [command.device]: true}
    if (command.action === 'issue') next.grants = { ...state.grants, [id]: { epoch: command.epoch, grant: command.grant } }
    if (command.action === 'delegate') next.delegations = { ...(state.delegations ?? {}), [id]: { epoch: command.epoch, delegation: command.delegation } }
    if (command.action === 'revoke') next.revoked = { ...state.revoked, [command.generation]: [...new Set([...(state.revoked[command.generation] ?? []),command.epoch])].sort() }
    if (command.action === 'rotate') {
      next.epochs = { ...state.epochs, [id]: { ...command.policy, parent: command.epoch, carry: command.carry } }
      next.successors = { ...state.successors, [command.epoch]: [...state.successors[command.epoch] ?? [], id].sort() }
    }
  }
  return { state: next, accepted: true, code: null }
}

/** Two quorum-certified successors are an explicit governance conflict. Never let a
 * late former controller select a replacement policy by timestamp or hash grinding. */
export function authorityEpochChain(state: AuthorityState): readonly string[] | null {
  const chain = ['root']
  const seen = new Set(chain)
  for (let depth = 0; depth < Object.keys(state.epochs).length; depth++) {
    const next = state.successors[chain.at(-1)!] ?? []
    if (next.length === 0) return chain
    if (next.length !== 1 || seen.has(next[0]!) || state.epochs[next[0]!] === undefined) return null
    chain.push(next[0]!)
    seen.add(next[0]!)
  }
  return null
}
export function authorityAudienceMatches(rule: AuthorityAudience, authority: string, target: string): boolean {
  return rule === 'any' || (rule === 'self' ? authority === target : rule.includes(target))
}
function isGenerationLiveAtEpoch(state: AuthorityState, generation: string, originEpoch: string, epoch: string): boolean {
  const revocations = state.revoked[generation] ?? []
  const seen = new Set<string>()
  while (epoch !== originEpoch) {
    if (revocations.includes(epoch) || seen.has(epoch)) return false
    seen.add(epoch)
    const node = state.epochs[epoch]
    if (!node?.parent || !node.carry.includes(generation)) return false
    epoch = node.parent
  }
  return !revocations.includes(originEpoch)
}
function grantAtEpoch(state: AuthorityState, generation: string, epoch: string): AuthorityDeviceGrant | null {
  const row = state.grants[generation]
  if (!row || state.retiredDevices?.[row.grant.device ?? row.grant.publicKey]) return null
  if (row.parent && !grantAtEpoch(state, row.parent, epoch)) return null
  return isGenerationLiveAtEpoch(state, generation, row.epoch, epoch) ? row.grant : null
}
export function authorityGrant(state: AuthorityState, generation: string): AuthorityDeviceGrant | null {
  const chain = authorityEpochChain(state)
  return chain ? grantAtEpoch(state, generation, chain.at(-1)!) : null
}
function delegationAtEpoch(state: AuthorityState, generation: string, epoch: string): AuthorityDelegateGrant | null {
  const row = state.delegations?.[generation]
  if (!row) return null
  return isGenerationLiveAtEpoch(state, generation, row.epoch, epoch) ? row.delegation : null
}
export function authorityDelegation(state: AuthorityState, generation: string): AuthorityDelegateGrant | null {
  const chain = authorityEpochChain(state)
  return chain ? delegationAtEpoch(state, generation, chain.at(-1)!) : null
}
/**
 * Shared predicate for whether a recovery credential key is active in the current controller epoch.
 * Used by both `$authority` recovery checks and `$admission` keyring-recovery key-distribution gates.
 */
export function isAuthorityRecoveryActive(
  authority: { readonly available?: boolean; readonly recovery?: AuthorityState['recovery'] } | null | undefined,
  activeEpoch: string | null | undefined,
  publicKey: string,
): boolean {
  if (!authority?.available || !authority.recovery || typeof activeEpoch !== 'string') return false
  return authority.recovery.key === publicKey && authority.recovery.epoch === activeEpoch
}
export function authorityDevices(state: AuthorityState, authority: string, publicKey: string, target: string) {
  if (!HASH.test(authority) || !HASH.test(target) || !SIGNER.test(publicKey)) return invalid()
  return Object.keys(state.grants).sort().flatMap(generation => {
    const grant = authorityGrant(state, generation)
    return grant?.publicKey === publicKey && authorityAudienceMatches(grant.audiences, authority, target) ? [{ generation, ...grant }] : []
  })
}

export interface AuthorityView extends AuthorityState {
  readonly format: 'chronolog-authority-state/v1'
  readonly available: boolean
  readonly coverage: readonly string[]
}
export type AuthorityQuery = {readonly kind: 'grant'; readonly generation: string}
  | {readonly kind: 'delegation'; readonly generation: string}
  | {readonly kind: 'devices'; readonly publicKey: string; readonly target: string}
  | {readonly kind: 'authorized';readonly generation:string;readonly publicKey:string;readonly wrapKey:string;readonly target:string;readonly capability:string}
  | {readonly kind: 'delegated';readonly generation:string;readonly delegateLogId:string;readonly target:string;readonly capability:string;readonly delegateCapability?:string;readonly minMaxDepth?:number}
  | {readonly kind: 'controllers' | 'view'}
export function normalizeAuthorityQuery(raw: unknown): AuthorityQuery {
  const q = record(raw)
  if (q.kind === 'grant' || q.kind === 'delegation') {
    fields(q, ['kind', 'generation'])
    if (typeof q.generation !== 'string' || !HASH.test(q.generation)) return invalid()
    return {kind:q.kind, generation:q.generation}
  }
  if (q.kind === 'devices') {
    fields(q, ['kind', 'publicKey', 'target'])
    if (typeof q.publicKey !== 'string' || !SIGNER.test(q.publicKey) || typeof q.target !== 'string' || !HASH.test(q.target)) return invalid()
    return {kind:q.kind, publicKey:q.publicKey, target:q.target}
  }
  if (q.kind === 'authorized') {
    fields(q,['kind','generation','publicKey','wrapKey','target','capability'])
    if(typeof q.generation!=='string' || !HASH.test(q.generation) || typeof q.publicKey!=='string' || !SIGNER.test(q.publicKey) ||
       typeof q.wrapKey!=='string' || !WRAP.test(q.wrapKey) || typeof q.target!=='string' || !HASH.test(q.target) || typeof q.capability!=='string' || !NAME.test(q.capability)) return invalid()
    return {kind:q.kind,generation:q.generation,publicKey:q.publicKey,wrapKey:q.wrapKey,target:q.target,capability:q.capability}
  }
  if (q.kind === 'delegated') {
    const allowed = ['kind', 'generation', 'delegateLogId', 'target', 'capability']
    if (q.delegateCapability !== undefined) allowed.push('delegateCapability')
    if (q.minMaxDepth !== undefined) allowed.push('minMaxDepth')
    fields(q, allowed)
    if (typeof q.generation !== 'string' || !HASH.test(q.generation) || typeof q.delegateLogId !== 'string' || !HASH.test(q.delegateLogId) ||
        typeof q.target !== 'string' || !HASH.test(q.target) || typeof q.capability !== 'string' || !NAME.test(q.capability) ||
        (q.delegateCapability !== undefined && (typeof q.delegateCapability !== 'string' || !NAME.test(q.delegateCapability))) ||
        (q.minMaxDepth !== undefined && (typeof q.minMaxDepth !== 'number' || !Number.isInteger(q.minMaxDepth) || q.minMaxDepth < 1 || q.minMaxDepth > MAX_AUTHORITY_DELEGATION_DEPTH))) return invalid()
    return {
      kind: 'delegated',
      generation: q.generation,
      delegateLogId: q.delegateLogId,
      target: q.target,
      capability: q.capability,
      ...(q.delegateCapability !== undefined ? { delegateCapability: q.delegateCapability } : {}),
      ...(q.minMaxDepth !== undefined ? { minMaxDepth: q.minMaxDepth } : {}),
    }
  }
  if (q.kind === 'controllers' || q.kind === 'view') {fields(q, ['kind']); return {kind:q.kind}}
  return invalid()
}
/** Normalize an `$authority` observation projection query (`authorized` or `delegated`) via the single authority validator. */
export function normalizeAuthorityProjectionQuery(
  raw: unknown,
): Extract<AuthorityQuery, { readonly kind: 'authorized' | 'delegated' }> | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const kind = (raw as { readonly kind?: unknown }).kind
  if (kind !== 'authorized' && kind !== 'delegated') return null
  try {
    const q = normalizeAuthorityQuery(raw)
    return q.kind === 'authorized' || q.kind === 'delegated' ? q : null
  } catch {
    return null
  }
}
/** Query of a view derived by the pinned authority interpretation. */
export function queryAuthority(view: AuthorityView, source: string, raw: unknown): JsonValue {
  if (!view.available) return null
  if (raw === null) return view as unknown as JsonValue
  const q = normalizeAuthorityQuery(raw)
  if (q.kind === 'view') return view as unknown as JsonValue
  if (q.kind === 'grant') {
    const grant = authorityGrant(view, q.generation)
    return grant ? {generation:q.generation, ...grant} as unknown as JsonValue : null
  }
  if (q.kind === 'delegation') {
    const delegation = authorityDelegation(view, q.generation)
    return delegation ? {generation:q.generation, ...delegation} : null
  }
  if (q.kind === 'devices') return authorityDevices(view, source, q.publicKey, q.target) as unknown as JsonValue
  if(q.kind==='authorized') {
    const grant=authorityGrant(view,q.generation)
    return grant!==null && grant.publicKey===q.publicKey && grant.wrapKey===q.wrapKey && grant.capabilities.includes(q.capability) && authorityAudienceMatches(grant.audiences,source,q.target)
  }
  if (q.kind === 'delegated') {
    const d = authorityDelegation(view, q.generation)
    return d !== null
      && d.delegateLogId === q.delegateLogId
      && d.capabilities.includes(q.capability)
      && (q.delegateCapability === undefined || d.delegateCapability === q.delegateCapability)
      && (d.maxDepth ?? 0) >= (q.minMaxDepth ?? 0)
      && authorityAudienceMatches(d.audiences, source, q.target)
  }
  const chain = authorityEpochChain(view)
  return chain ? {epoch: chain.at(-1)!, ...view.epochs[chain.at(-1)!]!} : null
}

/** Reserved context namespace produced only by the exact pinned authority interpretation. */
export const AUTHORITY_CONTEXT = 'chronolog.authority'
export interface AuthorityInterpretationFact {
  readonly id: string
  readonly logId: string
  readonly author: string
  readonly requestKey: string
  readonly intent: string
  readonly visibility: string
  readonly updates: readonly { readonly topic: string; readonly input: unknown }[]
  readonly assumptions?: unknown
  readonly importedFrom?: unknown
  readonly historyInclusion?: unknown
  readonly attestation?: unknown
  readonly encryptionContext?: unknown
}
export interface AuthorityInterpretationContext {
  readonly format: 'chronolog-authority-interpretation/v1'
  readonly source: string
  readonly policy: AuthorityPolicy
  readonly view: AuthorityView
  readonly outcomes: Readonly<Record<string, { readonly accepted: boolean; readonly code: string | null }>>
  readonly contributors: readonly string[]
}
/** Canonical application envelope; command.action belongs to the domain data, not dispatch. */
export function authorityEndorsement(raw: unknown): AuthorityCommand {
  const envelope = record(raw); fields(envelope, ['command', 'arguments'])
  if (envelope.command !== 'endorse') return invalid()
  const args = record(envelope.arguments); fields(args, ['command'])
  return normalizeAuthorityCommand(args.command)
}
export function validateAuthorityFact(source: string, fact: AuthorityInterpretationFact): AuthorityCommand {
  if (!HASH.test(source) || fact.logId !== source || fact.visibility !== 'public' || fact.updates.length !== 1 ||
      fact.updates[0]!.topic !== AUTHORITY_TOPIC || fact.assumptions !== undefined || fact.importedFrom !== undefined ||
      fact.historyInclusion !== undefined || fact.attestation !== undefined || fact.encryptionContext !== undefined) return invalid()
  return authorityEndorsement(fact.updates[0]!.input)
}
/**
 * Derive authority from an explicitly selected sequence. Request binding happens before domain
 * folding and includes every public request, so a failed/conflicting endorsement cannot acquire
 * authority through a separate evaluator. Private facts never affect this public context.
 */
export function deriveAuthorityContext(options: {
  readonly source: string
  readonly policy: AuthorityPolicy
  readonly facts: readonly AuthorityInterpretationFact[]
  readonly commands: readonly string[]
  readonly knowledge?: readonly string[]
}): AuthorityInterpretationContext {
  const { source } = options
  if (!HASH.test(source)) return invalid()
  const policy = normalizeAuthorityPolicy(options.policy)
  const facts = new Map(options.facts.map(fact => [fact.id, fact]))
  if (facts.size !== options.facts.length || new Set(options.commands).size !== options.commands.length) return invalid()
  const selected = options.commands.map(id => { const fact = facts.get(id); if (!fact) return invalid(); return fact })
    .filter(fact => fact.logId === source && fact.visibility === 'public')
  const attempts = selectRequestAttempts(selected)
  let state = initialAuthorityState(policy)
  const coverage = new Set(selected.map(fact => fact.id))
  const contributors: string[] = []
  const outcomes: Record<string, { accepted: boolean; code: string | null }> = Object.create(null) as Record<string, { accepted: boolean; code: string | null }>
  for (const fact of selected) {
    if (!fact.updates.some(update => update.topic === AUTHORITY_TOPIC)) continue
    let command: AuthorityCommand | undefined
    try {
      command = validateAuthorityFact(source, fact)
      if (authorityContributor(state, command, fact.author)) contributors.push(fact.id)
    } catch { /* Invalid signed inputs acquire no contribution permission. */ }
    const attempt = attempts.get(fact.id)!
    if (attempt.kind !== 'first') {
      if (attempt.kind === 'retry') {
        outcomes[fact.id] = outcomes[attempt.first] ?? { accepted: false, code: 'authority:invalid' }
      } else outcomes[fact.id] = { accepted: false, code: 'operation_conflict' }
      continue
    }
    try {
      if (command === undefined) return invalid()
      const result = endorseAuthority(state, source, fact.author, command)
      state = result.state
      outcomes[fact.id] = { accepted: result.accepted, code: result.code }
    } catch { outcomes[fact.id] = { accepted: false, code: 'authority:invalid' } }
  }
  const available = (options.knowledge ?? []).every(id => coverage.has(id))
  return { format: 'chronolog-authority-interpretation/v1', source, policy,
    view: { format: 'chronolog-authority-state/v1', available, ...state, coverage: [...coverage].sort() }, outcomes, contributors: contributors.sort() }
}
