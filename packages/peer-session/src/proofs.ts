/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export type { ReceiptProof, ReceiptLimits } from '../../materializer/src/receipt-runtime.js'
/** The outsider verifier of page observations: a packet, nothing else (docs/PAGE_OBSERVATIONS.md). */
export { verifyPageObservation, createPageObservation, decodePageObservationPacket, encodePageObservationPacket, normalizePageCertificate, normalizePageProjection, pageObservationId, pageExportDigest,
  pageCoverageStatus, pageKnowledgeKey,
  type PageObservationPacket, type PageObservationVerdict, type PageObservationCertificate, type PageObservationProjection, type PageConsent, type VerifyPageObservationOptions } from './page-observation.js'
export { SEQUENCE_VERIFIER_CAS_REF, SEQUENCE_VERIFIER_SHA256 } from '../../materializer/src/sequence-proof-artifact.js'
/** Finality certificates (`chronolog-finality-certificate/v3`), what a release observes, and a channel followed by both. */
export { FINALITY_CERTIFICATE_FORMAT, validateFinalityCertificate, encodeFinalityCertificate, decodeFinalityCertificate, putFinalityCertificate,
  finalityCertificateRef, readFinalityCertificate, putDecidedSet, readDecidedSet, putHeldFacts, readHeldFacts, anchorQuorumBinding,
  verifyFinalityCertificate, createFinalityCertificate, createSequenceFinalityCertificate, certifyDomain, finalityExclusionCommitment,
  type FinalityCut, type FinalitySegment, type FinalityCertificate, type FinalityHeldFact, type FinalityQuotaPeer, type FinalityVerdict } from './finality-certificate.js'
export * from './release-observation.js'
export * from './channel-follower.js'
