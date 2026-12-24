/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export type { ReceiptProof, ReceiptLimits } from '../../materializer/src/receipt-runtime.js'
export { RECEIPT_VERIFIER_CAS_REF, RECEIPT_VERIFIER_SHA256 } from '../../materializer/src/receipt-verifier-artifact.js'
/** Finality certificates (`chronolog-finality-certificate/v3`). */
export { FINALITY_CERTIFICATE_FORMAT, validateFinalityCertificate, encodeFinalityCertificate, decodeFinalityCertificate, putFinalityCertificate,
  finalityCertificateRef, readFinalityCertificate, putDecidedSet, readDecidedSet, putHeldFacts, readHeldFacts, anchorQuorumBinding,
  verifyFinalityCertificate, createFinalityCertificate, createSequenceFinalityCertificate, certifyDomain, finalityExclusionCommitment,
  type FinalityCut, type FinalitySegment, type FinalityCertificate, type FinalityHeldFact, type FinalityQuotaPeer, type FinalityVerdict } from './finality-certificate.js'
