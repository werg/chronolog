/** Independent replay inputs travel with snapshots, but never inherit a snapshot sealer's trust. */
import type { AdmissionEvidence } from '@chronolog/authority'
import type { KernelMaterializedCache } from '@chronolog/materializer'

export function snapshotIndependentEvidence(cache: KernelMaterializedCache): readonly AdmissionEvidence[] {
  return [
    ...(cache.observationEvidence ?? []).map(certificate => ({
      kind: 'observation', payload: { logId: cache.logId, certificate }, data: null,
    })),
    ...(cache.keyExposures ?? []),
  ] as unknown as readonly AdmissionEvidence[]
}

/** A maintained predicate may revise any earlier outcome; a state-only frontier cannot undo it. */
export function snapshotRequiresReplayHistory(cache: KernelMaterializedCache): boolean {
  return (cache.observationEvidence?.length ?? 0) > 0 || (cache.keyExposures?.length ?? 0) > 0
}
