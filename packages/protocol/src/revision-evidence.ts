import { assertInterpretationRef, assertTopicRevision, interpretationCommitment, topicRevisionId,
  type RevisionClaim, type TopicRevision } from './interpretation.js'

/** A process-local computation capability. It does not settle input or confer consensus authority. */
export interface VerifiedRevision {
  readonly kind: 'chronolog-verified-revision/v1'
  readonly revision: TopicRevision
  readonly id: string
  readonly claims: readonly RevisionClaim[]
  readonly method: 'replay'
  readonly trustAnchor: string
  readonly assumptions: readonly string[]
  readonly evidence: string
}
export type RevisionVerificationResult =
  | { readonly kind: 'verified'; readonly accepted: VerifiedRevision }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'unsupported'; readonly reason: string }
  | { readonly kind: 'missing'; readonly requirements: readonly string[] }

const verified = new WeakSet<object>()
function freezeTree<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freezeTree(child)
    Object.freeze(value)
  }
  return value
}
function mint(value: Omit<VerifiedRevision, 'kind'>): VerifiedRevision {
  const result = freezeTree(structuredClone({ kind: 'chronolog-verified-revision/v1' as const, ...value }))
  verified.add(result)
  return result
}
/** Copies and serialized flags cannot recreate independently verified computation. */
export function isVerifiedRevision(value: unknown): value is VerifiedRevision {
  return typeof value === 'object' && value !== null && verified.has(value)
}

export class InterpretationMissingError extends Error {
  constructor(readonly requirements: readonly string[]) { super('INTERPRETATION_MISSING'); this.name = 'InterpretationMissingError' }
}

/**
 * Receiver-controlled recomputation must derive the plan from the exact input and execute it.
 * The callback returns the same production revision format; no claimed serialized trust flag
 * or host cache is accepted in lieu of recomputation.
 */
export async function verifyReplayedRevision(options: {
  readonly revision: TopicRevision
  readonly trustAnchor: string
  readonly inheritedAssumptions: readonly string[]
  readonly derive: (input: string, definition: string) => Promise<TopicRevision>
}): Promise<RevisionVerificationResult> {
  try {
    assertTopicRevision(options.revision)
    assertInterpretationRef(options.trustAnchor)
    const expected = structuredClone(options.revision)
    const actual = await options.derive(expected.input, expected.definition)
    const id = topicRevisionId(expected)
    if (topicRevisionId(actual) !== id) return { kind: 'invalid', reason: 'replay-mismatch' }
    return { kind: 'verified', accepted: mint({
      revision: expected, id, claims: ['execution', 'interpretation'], method: 'replay',
      trustAnchor: options.trustAnchor, assumptions: [...options.inheritedAssumptions],
      evidence: interpretationCommitment('replay', { revision: id, anchor: options.trustAnchor }),
    }) }
  } catch (error) {
    return error instanceof InterpretationMissingError ? { kind: 'missing', requirements: [...error.requirements] } :
      { kind: 'invalid', reason: 'replay-invalid' }
  }
}
