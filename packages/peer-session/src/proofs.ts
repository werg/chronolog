/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export { createExecutionWitness, verifyExecutionWitness, executionWitnessId } from '../../materializer/src/execution-witness.js'
export type { ExecutionWitness, ExecutionWitnessStatement, ExecutionWitnessQuery, ExecutionWitnessQueryResult,
  ExecutionWitnessQueryOutcome, ExecutionWitnessNode, ExecutionWitnessBudget, CreateExecutionWitnessResult,
  VerifyExecutionWitnessResult } from '../../materializer/src/execution-witness.js' 
export { createSequenceProofVerifier } from '../../materializer/src/sequence-proof.js'
export type { SequenceProof, SequenceProofBundle, SequenceProgram, SequenceRequirement } from '../../materializer/src/sequence-proof.js'
export type { ReceiptProof, ReceiptLimits } from '../../materializer/src/receipt-runtime.js'
