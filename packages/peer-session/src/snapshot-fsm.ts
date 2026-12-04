/** Abstract verifier state used by formal/model conformance checks, never a trust policy. */
export interface SnapshotFsmState {
  readonly adoptedKind: 'none' | 'pending' | 'replayed'
  readonly adoptedSealer: string
  readonly adoptedFrontier: number
  readonly adoptedForged: boolean
  readonly ownCacheSealed: boolean
  readonly checkpointSigned: boolean
  readonly rejectedPersisted: readonly (readonly [string, number])[]
  readonly factsHeld: boolean
}
export type SnapshotFsmAction =
  | { readonly type: 'ReceiveBundle'; readonly sealer: string; readonly frontier: number; readonly forged: boolean }
  | { readonly type: 'ReceiveSignature' | 'ReceiveMemo' | 'DeliverFacts' | 'Recompute' | 'SealOwnCache' | 'SignCheckpoint' | 'Reload' | 'InvalidateEvidence' }
export function stepSnapshotFsm(s: SnapshotFsmState, action: SnapshotFsmAction): SnapshotFsmState {
  switch (action.type) {
    case 'ReceiveBundle':
      if (s.rejectedPersisted.some(([sealer, frontier]) => sealer === action.sealer && frontier === action.frontier)) return s
      return { ...s, adoptedKind: 'pending', adoptedSealer: action.sealer, adoptedFrontier: action.frontier, adoptedForged: action.forged, factsHeld: false, ownCacheSealed: false, checkpointSigned: false }
    case 'DeliverFacts': return { ...s, factsHeld: true }
    case 'Recompute':
      if (!s.factsHeld || s.adoptedKind !== 'pending') return s
      return { ...s, adoptedKind: 'replayed', adoptedSealer: 'none', adoptedForged: false,
        rejectedPersisted: s.adoptedForged ? [...s.rejectedPersisted, [s.adoptedSealer, s.adoptedFrontier] as const] : s.rejectedPersisted }
    case 'SealOwnCache': return s.adoptedKind === 'replayed' ? { ...s, ownCacheSealed: true } : s
    case 'SignCheckpoint': return s.adoptedKind === 'replayed' ? { ...s, checkpointSigned: true } : s
    case 'InvalidateEvidence': return { ...s, adoptedKind: 'none', adoptedSealer: 'none', adoptedFrontier: 0, adoptedForged: false, factsHeld: false, ownCacheSealed: false, checkpointSigned: false }
    case 'ReceiveSignature': case 'ReceiveMemo': case 'Reload': return s
  }
}
export function assertSnapshotFsmInvariants(s: SnapshotFsmState): void {
  if ((s.ownCacheSealed || s.checkpointSigned) && s.adoptedKind !== 'replayed') throw new Error('SNAPSHOT_COMPUTATION_REQUIRED')
  if (s.adoptedKind === 'replayed' && (s.adoptedForged || !s.factsHeld)) throw new Error('SNAPSHOT_REPLAY_UNSOUND')
}
