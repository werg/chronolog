import { assertDecisionStatement, interpretationCommitment } from './interpretation.js'
import { assertProtocolInterpretationValue, type ProtocolInterpretationValue } from './protocol-value.js'
import type { DecisionCertificate } from './revision-evidence.js'

/** Portable original evidence for a fixed-epoch protocol/application checkpoint. No trust flags. */
export interface ProtocolCheckpoint {
  readonly format: 'chronolog-protocol-checkpoint/v1'
  readonly value: ProtocolInterpretationValue
  readonly certificate: DecisionCertificate
}
export function assertProtocolCheckpoint(checkpoint: ProtocolCheckpoint): void {
  if (checkpoint === null || typeof checkpoint !== 'object' || Object.keys(checkpoint).length !== 3 ||
      checkpoint.format !== 'chronolog-protocol-checkpoint/v1') throw new Error('PROTOCOL_CHECKPOINT_FORMAT')
  assertProtocolInterpretationValue(checkpoint.value)
  const certificate = checkpoint.certificate
  if (certificate?.format !== 'chronolog-decision-certificate/v1' || Object.keys(certificate).length !== 3 ||
      !Array.isArray(certificate.signatures) || certificate.signatures.length > 4096) throw new Error('PROTOCOL_CHECKPOINT_CERTIFICATE')
  assertDecisionStatement(certificate.statement)
  if (certificate.statement.revision !== checkpoint.value.revision || certificate.statement.predecessor !== checkpoint.value.predecessor) throw new Error('PROTOCOL_CHECKPOINT_BINDING')
}
export function protocolCheckpointId(checkpoint: ProtocolCheckpoint): string {
  assertProtocolCheckpoint(checkpoint)
  return interpretationCommitment('protocol-checkpoint', checkpoint)
}
