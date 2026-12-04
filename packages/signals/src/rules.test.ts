import { describe, expect, it } from 'vitest'
import { firstMatchingSignalRule, signalRulesAllow, signalTopicMatches, type ResolvedSignalRule } from './index.js'

describe('first-match signal rules', () => {
  it('matches exact topics, "*" and trailing-* prefixes only', () => {
    expect(signalTopicMatches('*', 'anything')).toBe(true)
    expect(signalTopicMatches('presence', 'presence')).toBe(true)
    expect(signalTopicMatches('agent/*', 'agent/stream')).toBe(true)
    expect(signalTopicMatches('agent/*', 'agents')).toBe(false)
    expect(signalTopicMatches('a*b', 'a-b')).toBe(false)
  })

  it('lets the first matching rule decide and denies when nothing matches', () => {
    const rules: ResolvedSignalRule[] = [
      { topicPattern: 'agent/*', effect: 'deny' },
      { topicPattern: '*', effect: 'allow', maxTtlMs: 5000 },
    ]
    expect(signalRulesAllow(rules, 'agent/stream')).toBe(false)
    expect(signalRulesAllow(rules, 'presence')).toBe(true)
    expect(firstMatchingSignalRule(rules, 'presence')?.maxTtlMs).toBe(5000)
    expect(signalRulesAllow([], 'presence')).toBe(false)
    expect(signalRulesAllow([{ topicPattern: 'cursor', effect: 'allow' }], 'presence')).toBe(false)
  })
})
