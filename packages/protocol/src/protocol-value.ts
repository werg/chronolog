import { assertInterpretationRef, interpretationCommitment } from './interpretation.js'

/** A consensus value names one published computation and its semantic predecessor. */
export interface ProtocolInterpretationValue {
  readonly id: string
  readonly proposal: string
  readonly revision: string
  readonly predecessor: string | null
}
export function protocolInterpretationValue(proposal: string, revision: string, predecessor: string | null): ProtocolInterpretationValue {
  assertInterpretationRef(proposal); assertInterpretationRef(revision)
  if (predecessor !== null) assertInterpretationRef(predecessor)
  const value = { proposal, revision, predecessor }
  return { id: interpretationCommitment('protocol-value', value), ...value }
}
export function assertProtocolInterpretationValue(value: ProtocolInterpretationValue): void {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 4 ||
      Object.keys(value).some(key => !['id', 'proposal', 'revision', 'predecessor'].includes(key)) ||
      value.id !== protocolInterpretationValue(value.proposal, value.revision, value.predecessor).id) throw new Error('PROTOCOL_VALUE_INVALID')
}
