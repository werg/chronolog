/**
 * Pure, synchronous, 1-to-1 Snapshot Trust finite state machine isomorphic to
 * `specs/tla/SnapshotTrust.tla`. Drives and cross-checks `SessionSnapshots` transitions and
 * produces exact TLA+-validatable `chronolog-trace/v1` states.
 */
export interface SnapshotFsmState {
  readonly trustPolicy: 'verify' | 'administrators' | 'none'
  readonly admissionMode: 'normal' | 'paranoid'
  readonly admins: readonly string[]
  readonly removedAdmins: readonly string[]
  readonly adoptedKind: 'none' | 'provisional' | 'admin-trusted' | 'replayed'
  readonly adoptedSealer: string
  readonly adoptedFrontier: number
  readonly adoptedScope: 'none' | 'app' | 'control'
  readonly adoptedForged: boolean
  readonly ownCacheSealed: boolean
  readonly checkpointSigned: boolean
  readonly rejectedPersisted: readonly string[]
  readonly factsHeld: boolean
}

export type SnapshotFsmAction =
  | { readonly type: 'SetTrustPolicy'; readonly policy: 'verify' | 'administrators' | 'none' }
  | { readonly type: 'SetAdmissionMode'; readonly mode: 'normal' | 'paranoid' }
  | { readonly type: 'RemoveAdmin'; readonly sealer: string }
  | { readonly type: 'AdoptForeignBundle'; readonly sealer: string; readonly frontier: number; readonly scope: 'app' | 'control'; readonly forged: boolean }
  | { readonly type: 'DeliverFacts' }
  | { readonly type: 'SettleOrAudit' }
  | { readonly type: 'SealOwnCache' }
  | { readonly type: 'SignCheckpoint' }
  | { readonly type: 'Reload' }

export function effectiveSnapshotTrust(s: SnapshotFsmState): 'verify' | 'administrators' | 'none' {
  return s.admissionMode === 'paranoid' ? 'none' : s.trustPolicy
}

export function isCurrentAdmin(s: SnapshotFsmState, sealer: string): boolean {
  return s.admins.includes(sealer) && !s.removedAdmins.includes(sealer)
}

function downgradeAdminTrusted(s: SnapshotFsmState): SnapshotFsmState {
  if (s.adoptedKind !== 'admin-trusted') return s
  if (s.adoptedScope === 'control') {
    return {
      ...s,
      adoptedKind: 'none',
      adoptedSealer: 'none',
      adoptedFrontier: 0,
      adoptedScope: 'none',
      adoptedForged: false,
      ownCacheSealed: false,
      checkpointSigned: false,
    }
  }
  return { ...s, adoptedKind: 'provisional' }
}

//@ requires true
//@ ensures effectiveSnapshotTrust(res) === 'none' => res.adoptedKind !== 'admin-trusted'
//@ ensures res.ownCacheSealed => (res.adoptedKind === 'replayed' && !res.adoptedForged)
//@ ensures res.checkpointSigned => (res.adoptedKind === 'replayed' && !res.adoptedForged)
export function stepSnapshotFsm(s: SnapshotFsmState, act: SnapshotFsmAction): SnapshotFsmState {
  switch (act.type) {
    case 'SetTrustPolicy': {
      const next: SnapshotFsmState = { ...s, trustPolicy: act.policy }
      return effectiveSnapshotTrust(next) !== 'administrators' ? downgradeAdminTrusted(next) : next
    }
    case 'SetAdmissionMode': {
      const next: SnapshotFsmState = { ...s, admissionMode: act.mode }
      return act.mode === 'paranoid' ? downgradeAdminTrusted(next) : next
    }
    case 'RemoveAdmin': {
      if (!s.admins.includes(act.sealer)) return s
      const next: SnapshotFsmState = {
        ...s,
        admins: s.admins.filter(a => a !== act.sealer),
        removedAdmins: [...new Set([...s.removedAdmins, act.sealer])].sort(),
      }
      return next.adoptedSealer === act.sealer ? downgradeAdminTrusted(next) : next
    }
    case 'AdoptForeignBundle': {
      if (s.adoptedKind !== 'none') return s
      const eff = effectiveSnapshotTrust(s)
      if (eff === 'none') return s
      const key = `${act.sealer}:${String(act.frontier)}`
      if (s.rejectedPersisted.includes(key)) return s
      const kind = eff === 'administrators' && isCurrentAdmin(s, act.sealer) ? 'admin-trusted' : 'provisional'
      return {
        ...s,
        adoptedKind: kind,
        adoptedSealer: act.sealer,
        adoptedFrontier: act.frontier,
        adoptedScope: act.scope,
        adoptedForged: act.forged,
        ownCacheSealed: false,
        checkpointSigned: false,
      }
    }
    case 'DeliverFacts':
      return { ...s, factsHeld: true }
    case 'SettleOrAudit': {
      if (!s.factsHeld || (s.adoptedKind !== 'provisional' && s.adoptedKind !== 'admin-trusted')) return s
      if (s.adoptedForged) {
        const key = `${s.adoptedSealer}:${String(s.adoptedFrontier)}`
        return {
          ...s,
          rejectedPersisted: [...new Set([...s.rejectedPersisted, key])].sort(),
          adoptedKind: 'replayed',
          adoptedSealer: 'none',
          adoptedForged: false,
          ownCacheSealed: false,
          checkpointSigned: false,
        }
      }
      return { ...s, adoptedKind: 'replayed', adoptedSealer: 'none' }
    }
    case 'SealOwnCache':
      return s.adoptedKind === 'replayed' ? { ...s, ownCacheSealed: true } : s
    case 'SignCheckpoint':
      return s.adoptedKind === 'replayed' ? { ...s, checkpointSigned: true } : s
    case 'Reload':
      // Persisted rejected bundles, provisional, and admin-trusted bundles all survive reload!
      return s
  }
}

export function assertSnapshotFsmInvariants(s: SnapshotFsmState): void {
  if (s.admissionMode === 'paranoid' && (effectiveSnapshotTrust(s) !== 'none' || s.adoptedKind === 'admin-trusted')) {
    throw new Error('INV_PARANOID_FORCES_NONE_VIOLATED')
  }
  if (s.adoptedKind === 'admin-trusted' && !isCurrentAdmin(s, s.adoptedSealer)) {
    throw new Error('INV_REMOVED_ADMIN_TRUSTED_VIOLATED')
  }
  if (s.ownCacheSealed && (s.adoptedKind !== 'replayed' || s.adoptedForged)) {
    throw new Error('INV_PROVISIONAL_OWN_CACHE_VIOLATED')
  }
  if (s.checkpointSigned && (s.adoptedKind !== 'replayed' || s.adoptedForged)) {
    throw new Error('INV_CHECKPOINT_REQUIRES_REPLAYED_VIOLATED')
  }
  if (s.adoptedKind === 'replayed' && s.adoptedForged) {
    throw new Error('INV_REPLAYED_NEVER_FORGED_VIOLATED')
  }
}
