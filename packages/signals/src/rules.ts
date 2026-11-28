/**
 * First-match evaluation of signal rules that a policy source (Chronolog's `$admission`
 * `{ kind: 'signals', author }` query) has already resolved for one author.
 *
 * The policy source filters its rules down to those whose `authors` matchers (roles,
 * `scope:<name>`, `agent`, explicit keys, `'*'`) hold for the author, keeping their order.
 * The verifier then decides by topic: the first rule whose `topicPattern` matches decides
 * (`allow` or `deny`), and a topic no rule matches is denied.
 */
export interface ResolvedSignalRule {
  /** An exact topic, `'*'`, or a `'prefix*'` glob. */
  readonly topicPattern: string
  readonly effect: 'allow' | 'deny'
  readonly maxTtlMs?: number
  readonly allowRelay?: boolean
}

/** Whether a rule's `topicPattern` (exact, `'*'`, or trailing-`*` prefix glob) matches `topic`. */
export function signalTopicMatches(pattern: string, topic: string): boolean {
  if (pattern === '*' || pattern === topic) return true
  return pattern.endsWith('*') && pattern.indexOf('*') === pattern.length - 1 && topic.startsWith(pattern.slice(0, -1))
}

/** The first rule matching `topic`, or null (deny). */
export function firstMatchingSignalRule<R extends ResolvedSignalRule>(rules: readonly R[], topic: string): R | null {
  for (const rule of rules) if (signalTopicMatches(rule.topicPattern, topic)) return rule
  return null
}

/** First-match decision: true only when the first rule matching `topic` allows it. */
export function signalRulesAllow(rules: readonly ResolvedSignalRule[], topic: string): boolean {
  return firstMatchingSignalRule(rules, topic)?.effect === 'allow'
}
