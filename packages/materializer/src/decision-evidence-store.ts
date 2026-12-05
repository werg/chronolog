import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, equalBytes } from '@chronolog/canonical'
import { assertInterpretationRef, canonicalInterpretationBytes, cborToJson, interpretationCommitment, INTERPRETATION_LIMITS, type DecisionCertificate } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'

/** Immutable certificate bytes outlive active signing state and make checkpoints independently verifiable. */
export class DecisionEvidenceStore {
  readonly #store: BytesStore
  constructor(store: BytesStore) {
    if (store.conditionalBatch === undefined) throw new Error('DECISION_EVIDENCE_ATOMIC_STORE_REQUIRED')
    this.#store = store
  }
  async retain(certificate: DecisionCertificate): Promise<string> {
    const bytes = canonicalInterpretationBytes(certificate), id = interpretationCommitment('decision-certificate', certificate)
    const key = 'chronolog-decision-evidence:' + id
    if (!await this.#store.conditionalBatch!({ key, expected: null }, [{ key, value: bytes }], { durability: 'strict' })) {
      const existing = await this.#store.get(key)
      if (existing === null || !equalBytes(existing, bytes)) throw new Error('DECISION_EVIDENCE_CONFLICT')
    }
    return id
  }
  async read(id: string): Promise<DecisionCertificate | null> {
    assertInterpretationRef(id)
    const bytes = await this.#store.get('chronolog-decision-evidence:' + id)
    if (bytes === null) return null
    const certificate = cborToJson(assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: INTERPRETATION_LIMITS.maxBytes }), INTERPRETATION_LIMITS) as unknown as DecisionCertificate
    if (interpretationCommitment('decision-certificate', certificate) !== id) throw new Error('DECISION_EVIDENCE_CORRUPT')
    return certificate
  }
}
