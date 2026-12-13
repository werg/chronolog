/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export { createExecutionWitness, verifyExecutionWitness, executionWitnessId } from '../../materializer/src/execution-witness.js'
export type { ExecutionWitness, ExecutionWitnessStatement, ExecutionWitnessQuery, ExecutionWitnessQueryResult,
  ExecutionWitnessQueryOutcome, ExecutionWitnessNode, ExecutionWitnessBudget, CreateExecutionWitnessResult,
  VerifyExecutionWitnessResult } from '../../materializer/src/execution-witness.js' 
export { createSequenceProofVerifier } from '../../materializer/src/sequence-proof.js'
export type { SequenceProof, SequenceProofBundle, SequenceProgram, SequenceRequirement } from '../../materializer/src/sequence-proof.js'
export type { ReceiptProof, ReceiptLimits } from '../../materializer/src/receipt-runtime.js'
/** The outsider verifier of page observations: a packet, the pinned sequence verifier, nothing else (docs/PAGE_OBSERVATIONS.md). */
export { verifyPageObservation, decodePageObservationPacket, encodePageObservationPacket, normalizePageCertificate, pageObservationId, pageExportDigest,
  type PageObservationPacket, type PageObservationVerdict, type PageObservationCertificate, type PageReplayCertificate, type PageProofCertificate, type PageConsent, type VerifyPageObservationOptions } from './page-observation.js'
export { SEQUENCE_VERIFIER_CAS_REF, SEQUENCE_VERIFIER_SHA256 } from '../../materializer/src/sequence-proof-artifact.js'
