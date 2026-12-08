import type { JsonValue } from '@chronolog/protocol'
import { findRefutedTopicBindings } from './kernel-seals.js'

/**
 * Sorted names of the topics currently frozen by a refuted verification, purely from topic
 * state: the frozen entries of `findRefutedTopicBindings`, the one refutation rule the kernel
 * enforces (`verification_refuted`).
 */
//@ requires true
export function computeFrozenTopicsPure(topics: Readonly<Record<string, JsonValue>>): readonly string[] {
  return [...new Set(findRefutedTopicBindings(topics).filter(r => r.frozen).map(r => r.topic))].sort()
}
