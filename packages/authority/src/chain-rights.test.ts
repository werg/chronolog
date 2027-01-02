import { describe, expect, it } from 'vitest'
import { evaluatePowers, isMeant, type ChainPowerLink, type DeclaredWords, type Narrowing } from './chain-rights.js'
import { GUEST, NEVER, NOT_HELD } from './model.js'
import { MAX_LOANS, type Power } from './power.js'

const hash = (n: number): string => n.toString(16).padStart(2, '0').repeat(32)
const give = (may: readonly string[], at = '/', more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): Power => ({
  who: GUEST,
  may: [...may].sort(),
  at,
  ...more,
})
const lend = (may: readonly string[], at = '/', more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): Power => ({
  who: GUEST,
  may: [...may].sort(),
  at,
  from: 'me',
  ...more,
})

const NAMLU_WORDS: DeclaredWords = {
  'namlu.privileged': { label: 'Privileged plane', lend: 'never' },
  'catalog.publish': { label: 'Publish to catalog', lend: 'once' },
  'space.select': { label: 'Select rows' },
  'space.insert': { label: 'Insert rows' },
  'space.delete': { label: 'Delete rows' },
  'space.manage': { label: 'Manage Space' },
  'cas.read': { label: 'Read CAS' },
}

describe('ChainRights over rights.wasm', () => {
  const t0 = 1_700_000_000_000

  it('lets powerProblem refuse Power.modes, malformed Power.only, roles, and malformed powers', () => {
    const badOnly = { ...lend(['space.select'], 'space/1'), only: { tables: ['posts'] } } as unknown as Power
    const emptyOnly = { ...lend(['space.select'], 'space/1'), only: [] } as unknown as Power
    const upperKindOnly = { ...lend(['space.select'], 'space/1'), only: [{ of: 'Path', any: ['docs'] }] } as unknown as Power
    const unsortedOnly = { ...lend(['space.select'], 'space/1'), only: [{ of: 'path', any: ['b', 'a'] }] } as unknown as Power
    const withModes = { ...lend(['space.select'], 'space/1'), modes: ['supervised'] } as unknown as Power
    const rootBadOnly = { ...give(['space.select'], 'space/1'), only: { tables: ['posts'] } } as unknown as Power
    const rootWithRole = give(['role:writer'], '/')

    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [rootBadOnly],
      links: [],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*only/u)

    for (const malformed of [badOnly, emptyOnly, upperKindOnly, unsortedOnly]) {
      expect(() => evaluatePowers({
        rootWho: 'alice',
        rootPowers: [give(['*'], '/')],
        links: [{ who: 'agent-1', powers: [malformed] }],
        declaredWords: NAMLU_WORDS,
      })).toThrow(/CHAIN_POWER_INVALID.*only/u)
    }

    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [{ who: 'agent-1', powers: [withModes] }],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*modes/u)

    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [rootWithRole],
      links: [],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*roles/u)

    // Root power with `from` or link power without `from: 'me'` is refused
    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [lend(['space.select'], 'space/1')],
      links: [],
    })).toThrow(/CHAIN_POWER_INVALID/u)
    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/1')],
      links: [{ who: 'agent-1', powers: [give(['space.select'], 'space/1')] }],
    })).toThrow(/CHAIN_POWER_INVALID/u)

    // `mayLend` refuses malformed `only`, `modes`, empty arrays, and malformed powers
    const root = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    expect(root.mayLend([badOnly], t0)).toBe(false)
    expect(root.mayLend([emptyOnly], t0)).toBe(false)
    expect(root.mayLend([upperKindOnly], t0)).toBe(false)
    expect(root.mayLend([withModes], t0)).toBe(false)
    expect(root.mayLend([], t0)).toBe(false)
  })

  it('refuses place escalation, word escalation, and except bypass', () => {
    const rootPowers = [give(['space.select', 'space.insert'], 'space/a')]
    const link0: ChainPowerLink = {
      who: 'agent-0',
      id: hash(1),
      powers: [lend(['space.select', 'space.insert', 'space.delete'], 'space/*')],
    }
    const rights = evaluatePowers({
      rootWho: 'alice',
      rootPowers,
      links: [link0],
      declaredWords: NAMLU_WORDS,
    })

    // Valid narrowed sub-place and subset word succeed
    expect(rights.can('space.select', 'space/a', t0)).toBe(true)
    expect(rights.can('space.select', 'space/a/cas/x', t0)).toBe(true)
    // Sibling place, wildcard parent, and root are refused
    expect(rights.can('space.select', 'space/b', t0)).toBe(false)
    expect(rights.can('space.select', 'space/*', t0)).toBe(false)
    expect(rights.can('space.select', '/', t0)).toBe(false)
    // Word escalation (`space.delete` not held by root) is refused
    expect(rights.can('space.delete', 'space/a', t0)).toBe(false)
    expect(rights.via('space.delete', 'space/a', t0)).toEqual([])

    // Parent `mayLend` refuses widening `at` or adding unheld words
    const parent = evaluatePowers({ rootWho: 'alice', rootPowers, links: [], declaredWords: NAMLU_WORDS })
    expect(parent.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(true)
    expect(parent.mayLend([lend(['space.select'], 'space/a/cas')], t0)).toBe(true)
    expect(parent.mayLend([lend(['space.select'], 'space/*')], t0)).toBe(false)
    expect(parent.mayLend([lend(['space.select'], 'space/b')], t0)).toBe(false)
    expect(parent.mayLend([lend(['space.delete'], 'space/a')], t0)).toBe(false)

    // `except` exclusion cannot be recovered by a child using `'*'` or explicit naming
    const restricted = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/', { except: ['space.delete', 'write'] })],
      links: [{ who: 'agent-0', powers: [lend(['*'], 'space/a')] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(restricted.can('space.select', 'space/a', t0)).toBe(true)
    expect(restricted.can('read', 'space/a', t0)).toBe(true)
    expect(restricted.can('space.delete', 'space/a', t0)).toBe(false)
    expect(restricted.can('write', 'space/a', t0)).toBe(false)
    expect(restricted.words('space/a', t0)).not.toContain('space.delete')
    expect(restricted.words('space/a', t0)).not.toContain('write')
    expect(restricted.mayLend([lend(['space.delete'], 'space/a')], t0)).toBe(false)
    expect(restricted.mayLend([lend(['write'], 'space/a')], t0)).toBe(false)
  })

  it('clamps until across the line and refuses expired rights', () => {
    const rights = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a', { until: t0 + 10_000 })],
      links: [
        { who: 'agent-0', id: hash(10), powers: [lend(['space.select'], 'space/a', { until: t0 + 5_000 })] },
        { who: 'helper-1', id: hash(11), powers: [lend(['space.select'], 'space/a', { until: t0 + 99_000 })] },
      ],
      declaredWords: NAMLU_WORDS,
    })

    const via = rights.via('space.select', 'space/a', t0 + 1_000)
    expect(via).toHaveLength(1)
    expect(via[0]!.until).toBe(t0 + 5_000)
    expect(via[0]!.loans).toBe(2)
    expect(via[0]!.head).toBe('alice')
    expect(via[0]!.first).toBe('space/a')
    expect(rights.can('space.select', 'space/a', t0 + 5_000)).toBe(true)
    expect(rights.can('space.select', 'space/a', t0 + 5_001)).toBe(false)
    expect(rights.via('space.select', 'space/a', t0 + 5_001)).toEqual([])
    expect(rights.mayLend([lend(['space.select'], 'space/a')], t0 + 5_001)).toBe(false)
    expect(rights.mayLend([lend(['space.select'], 'space/a', { until: t0 + 500 })], t0 + 1_000)).toBe(false)
  })

  it('enforces lends: 0, lends: k, and MAX_LOANS = 8 (depth 9 refused)', () => {
    // lends: 0 on Link 0 allows Link 0 to act, but refuses Link 1 and mayLend
    const leaf = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a')],
      links: [{ who: 'job-0', powers: [lend(['space.select'], 'space/a', { lends: 0 })] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(leaf.can('space.select', 'space/a', t0)).toBe(true)
    expect(leaf.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(false)

    const illegalChild = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a')],
      links: [
        { who: 'job-0', powers: [lend(['space.select'], 'space/a', { lends: 0 })] },
        { who: 'helper-1', powers: [lend(['space.select'], 'space/a')] },
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(illegalChild.can('space.select', 'space/a', t0)).toBe(false)
    expect(illegalChild.via('space.select', 'space/a', t0)).toEqual([])

    // lends: 1 on Link 0 allows Link 1, refuses Link 2
    const twoHops = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a')],
      links: [
        { who: 'a0', powers: [lend(['space.select'], 'space/a', { lends: 1 })] },
        { who: 'a1', powers: [lend(['space.select'], 'space/a')] },
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(twoHops.can('space.select', 'space/a', t0)).toBe(true)
    expect(twoHops.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(false)

    // Depth 8 (`MAX_LOANS` loans) succeeds; depth 9 (`MAX_LOANS + 1`) is refused by rights.wasm
    const eightLinks: ChainPowerLink[] = Array.from({ length: MAX_LOANS }, (_, i) => ({
      who: `agent-${i}`,
      id: hash(0x20 + i),
      powers: [lend(['space.select'], 'space/a')],
    }))
    const atLimit = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a')],
      links: eightLinks,
      declaredWords: NAMLU_WORDS,
    })
    expect(atLimit.can('space.select', 'space/a', t0)).toBe(true)
    expect(atLimit.via('space.select', 'space/a', t0)[0]!.loans).toBe(MAX_LOANS)
    expect(atLimit.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(false)

    const overLimit = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a')],
      links: [...eightLinks, { who: 'agent-8', id: hash(0x30), powers: [lend(['space.select'], 'space/a')] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(overLimit.can('space.select', 'space/a', t0)).toBe(false)
    expect(overLimit.via('space.select', 'space/a', t0)).toEqual([])
    expect(overLimit.words('space/a', t0)).toEqual([])
  })

  it("enforces DeclaredWord.lend ('never' and 'once') and excludes PAGE_WORDS from '*'", () => {
    // `namlu.privileged` (`lend: 'never'`): root holds it ONLY when given by name, never via `'*'`, and NO agent holds it
    const rootNamed = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['namlu.privileged', 'catalog.publish', 'space.select'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    expect(rootNamed.can('namlu.privileged', '/', t0)).toBe(true)
    expect(rootNamed.can('catalog.publish', 'catalog', t0)).toBe(true)
    expect(rootNamed.mayLend([lend(['namlu.privileged'], '/')], t0)).toBe(false)
    expect(rootNamed.mayLend([lend(['catalog.publish'], 'catalog')], t0)).toBe(true)

    const rootWildcard = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    expect(rootWildcard.can('namlu.privileged', '/', t0)).toBe(false)
    expect(rootWildcard.can('vouch', '/', t0)).toBe(false)
    expect(rootWildcard.can('enter', '/', t0)).toBe(false)
    expect(rootWildcard.can('host', '/', t0)).toBe(false)
    expect(rootWildcard.can('device', '/', t0)).toBe(false)
    expect(rootWildcard.can('catalog.publish', 'catalog', t0)).toBe(true)

    // Link 0 (loans = 1): `namlu.privileged` refused even when root held it by name; `catalog.publish` (`lend: 'once'`) allowed!
    const agent0 = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['namlu.privileged', 'catalog.publish', 'space.select'], '/')],
      links: [{ who: 'agent-0', powers: [lend(['namlu.privileged', 'catalog.publish', 'space.select'], '/')] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(agent0.can('namlu.privileged', '/', t0)).toBe(false)
    expect(agent0.can('catalog.publish', 'catalog', t0)).toBe(true)
    expect(agent0.via('catalog.publish', 'catalog', t0)[0]!.loans).toBe(1)
    expect(agent0.mayLend([lend(['catalog.publish'], 'catalog')], t0)).toBe(false)
    expect(agent0.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(true)

    // Link 1 (loans = 2): `catalog.publish` (`lend: 'once'`) refused both by name and under `'*'`
    const helper1Explicit = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [
        { who: 'agent-0', powers: [lend(['catalog.publish', 'space.select'], '/')] },
        { who: 'helper-1', powers: [lend(['catalog.publish', 'space.select'], '/')] },
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(helper1Explicit.can('catalog.publish', 'catalog', t0)).toBe(false)
    expect(helper1Explicit.can('space.select', 'space/a', t0)).toBe(true)

    const helper1Wildcard = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [
        { who: 'agent-0', powers: [lend(['*'], '/')] },
        { who: 'helper-1', powers: [lend(['*'], '/')] },
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(helper1Wildcard.can('catalog.publish', 'catalog', t0)).toBe(false)
    expect(helper1Wildcard.can('namlu.privileged', '/', t0)).toBe(false)
    expect(helper1Wildcard.words('catalog', t0)).not.toContain('catalog.publish')
    expect(helper1Wildcard.words('/', t0)).not.toContain('namlu.privileged')
    expect(helper1Wildcard.can('space.select', 'space/a', t0)).toBe(true)
  })

  it('propagates laws and tied flags, isolates repeated hop party ids, and enforces revokedPowers and revokedParties', () => {
    const lawA = hash(0xa1)
    const lawB = hash(0xb2)
    const p0 = hash(0x50)
    const p1 = hash(0x51)
    const p2 = hash(0x52)

    const baseLinks: readonly ChainPowerLink[] = [
      { who: 'agent-0', id: p0, powers: [lend(['space.select', 'space.insert'], 'space/*', { laws: [lawA], tied: true })] },
      { who: 'agent-1', id: p1, powers: [lend(['space.select'], 'space/a', { laws: [lawB] })] },
      // Same `who` as hop 0 cannot escape hop 1's narrowing to `space/a` or regain `space.insert`
      { who: 'agent-0', id: p2, powers: [lend(['space.select', 'space.insert'], 'space/*')] },
    ]

    const active = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: baseLinks,
      declaredWords: NAMLU_WORDS,
    })
    expect(active.can('space.select', 'space/a', t0)).toBe(true)
    expect(active.can('space.select', 'space/b', t0)).toBe(false)
    expect(active.can('space.insert', 'space/a', t0)).toBe(false)
    const via = active.via('space.select', 'space/a', t0)[0]!
    expect(via.tied).toBe(true)
    expect(via.laws).toEqual([lawA, lawB])
    expect(via.loans).toBe(3)
    expect(via.until).toBe(NEVER)

    // Revoking middle link power id kills downstream chain
    const revokedMidPower = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: baseLinks,
      declaredWords: NAMLU_WORDS,
      revokedPowers: new Set([p1]),
    })
    expect(revokedMidPower.can('space.select', 'space/a', t0)).toBe(false)
    expect(revokedMidPower.until('space.select', 'space/a')).toBe(NOT_HELD)

    // Revoking middle party kills downstream chain
    const revokedMidParty = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: baseLinks,
      declaredWords: NAMLU_WORDS,
      revokedParties: new Set(['agent-1']),
    })
    expect(revokedMidParty.can('space.select', 'space/a', t0)).toBe(false)

    // Revoking root party kills entire chain
    const revokedRoot = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: baseLinks,
      declaredWords: NAMLU_WORDS,
      revokedParties: new Set(['alice']),
    })
    expect(revokedRoot.can('space.select', 'space/a', t0)).toBe(false)
    expect(revokedRoot.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(false)

    // Invalid places, words, and timestamps fail closed
    expect(active.can('space.select', 'topic:space/a', t0)).toBe(false)
    expect(active.can('not a word', 'space/a', t0)).toBe(false)
    expect(active.can('space.select', 'space/a', Number.NaN)).toBe(false)
    expect(active.can('space.select', 'space/a', -1)).toBe(false)
    expect(active.words('topic:space/a', t0)).toEqual([])
  })

  it('handles UTF-8 places and multi-power links cleanly', () => {
    const linkId = hash(0x70)
    const rights = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [{
        who: 'agent-0',
        id: linkId,
        powers: [
          lend(['space.select'], 'gämes/board'),
          lend(['cas.read'], 'gämes/board/cas'),
        ],
      }],
      declaredWords: NAMLU_WORDS,
    })

    expect(rights.can('space.select', 'gämes/board', t0)).toBe(true)
    expect(rights.can('cas.read', 'gämes/board/cas/blob', t0)).toBe(true)
    expect(rights.can('cas.read', 'gämes/board', t0)).toBe(false)
    expect(rights.via('space.select', 'gämes/board', t0)[0]!.first).toBe('/')

    // Revoking the multi-power link by its `link.id` kills every power in that link
    const revoked = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [{
        who: 'agent-0',
        id: linkId,
        powers: [
          lend(['space.select'], 'gämes/board'),
          lend(['cas.read'], 'gämes/board/cas'),
        ],
      }],
      declaredWords: NAMLU_WORDS,
      revokedPowers: new Set([linkId]),
    })
    expect(revoked.can('space.select', 'gämes/board', t0)).toBe(false)
    expect(revoked.can('cas.read', 'gämes/board/cas/blob', t0)).toBe(false)
  })

  it('refuses page-only words and device under *, clamps raised lends, stays immutable on queries, and computes maxUntil from rights.wasm', () => {
    const rootWildcard = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    for (const forbidden of ['vouch', 'enter', 'host', 'device']) {
      expect(rootWildcard.mayLend([lend([forbidden], '/')], t0)).toBe(false)
    }

    // Child cannot raise `lends` past parent's remaining loan budget
    const capped = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a', { lends: 1 })],
      links: [{ who: 'agent-0', powers: [lend(['space.select'], 'space/a', { lends: MAX_LOANS })] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(capped.can('space.select', 'space/a', t0)).toBe(true)
    expect(capped.mayLend([lend(['space.select'], 'space/a')], t0)).toBe(false)

    // `maxUntil` reads the clamped line expiry from rights.wasm, never overstated by an un-forwarded sibling power
    const mixed = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/', { until: t0 + 100_000 })],
      links: [
        {
          who: 'agent-0',
          powers: [
            lend(['space.select'], 'space/a', { until: t0 + 1_000 }),
            lend(['cas.read'], 'space/b', { until: t0 + 50_000 }),
          ],
        },
        {
          who: 'helper-1',
          powers: [lend(['space.select'], 'space/a', { until: t0 + 50_000 })],
        },
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(mixed.maxUntil([lend(['space.select'], 'space/a', { until: t0 + 50_000 })])).toBe(t0 + 1_000)

    // Querying arbitrary undeclared app words does not mutate `words()` output or internal state
    const beforeWords = rootWildcard.words('space/a', t0)
    expect(rootWildcard.can('unknown.one', 'space/a', t0)).toBe(true)
    expect(rootWildcard.can('unknown.two', 'space/a', t0)).toBe(true)
    expect(rootWildcard.mayLend([lend(['unknown.three'], 'space/a')], t0)).toBe(true)
    expect(rootWildcard.words('space/a', t0)).toEqual(beforeWords)

    // Duplicate `link.id` across links is refused even when links hold different numbers of powers
    const dupId = hash(0x80)
    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [
        { who: 'a0', id: dupId, powers: [lend(['space.select'], 'space/a')] },
        { who: 'a1', id: dupId, powers: [lend(['space.select'], 'space/a'), lend(['cas.read'], 'space/a/cas')] },
      ],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*duplicate link id/u)
  })

  it('carries Power.only through lending without widening, counts nothing narrowed in plain queries, and reports lines from rights.wasm', () => {
    const docs: Narrowing = { of: 'path', any: ['docs'] }
    const docsHelp: Narrowing = { of: 'path', any: ['docs', 'help'] }
    const docsSecret: Narrowing = { of: 'path', any: ['docs', 'secret'] }
    const blog: Narrowing = { of: 'path', any: ['blog'] }
    const hostA: Narrowing = { of: 'host', any: ['a.example'] }
    const cmdRead: Narrowing = { of: 'command', any: ['read'] }

    // 1. Refusals first: plain `can`, `until`, `via`, and `words` count NOTHING narrowed (including narrowed `write` and `*`)
    const narrowedOnly = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/', { only: [docs], until: t0 + 10_000 })],
      links: [{ who: 'a0', powers: [lend(['write', 'space.select'], 'space/a', { until: t0 + 5_000 })] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(narrowedOnly.can('write', 'space/a', t0)).toBe(false)
    expect(narrowedOnly.can('space.select', 'space/a', t0)).toBe(false)
    expect(narrowedOnly.until('write', 'space/a')).toBe(NOT_HELD)
    expect(narrowedOnly.until('space.select', 'space/a')).toBe(NOT_HELD)
    expect(narrowedOnly.via('write', 'space/a', t0)).toEqual([])
    expect(narrowedOnly.via('space.select', 'space/a', t0)).toEqual([])
    expect(narrowedOnly.words('space/a', t0)).toEqual([])
    // `only` refuses when any narrowing kind is unread, or when `atMs`/`reads` is invalid
    expect(narrowedOnly.only('space.select', 'space/a', t0)).toEqual([])
    expect(narrowedOnly.only('space.select', 'space/a', t0, [])).toEqual([])
    expect(narrowedOnly.only('space.select', 'space/a', t0, ['host'])).toEqual([])
    expect(() => narrowedOnly.only('space.select', 'space/a', t0, ['Path'])).toThrow(/reads/u)
    expect(() => (narrowedOnly as unknown as { only(w: string, p: string): unknown }).only('space.select', 'space/a')).toThrow(/atMs/u)
    // When 'path' is read, `only` reports the exact line from rights.wasm, `hasAnyAt` is true, and `maxUntil` clamps to 5_000
    const lines0 = narrowedOnly.only('space.select', 'space/a', t0, ['path'])
    expect(lines0).toEqual([[docs]])
    expect(isMeant(lines0, { path: 'docs' })).toBe(true)
    expect(isMeant(lines0, { path: 'blog' })).toBe(false)
    expect(isMeant(lines0, {})).toBe(false)
    expect(narrowedOnly.hasAnyAt('space/a', t0)).toBe(true)
    expect(narrowedOnly.hasAnyAt('space/b', t0)).toBe(false)
    expect(narrowedOnly.hasAnyAt('space/a', t0 + 5_001)).toBe(false)
    expect(narrowedOnly.maxUntil([lend(['space.select'], 'space/a', { until: t0 + 99_000 })])).toBe(t0 + 5_000)

    // 2. Lending across 4 hops NEVER widens: omitting `only`, listing extra values, or switching to disjoint values
    const multiHop = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a', { only: [docsHelp] })],
      links: [
        { who: 'a0', powers: [lend(['space.select'], 'space/a')] }, // omits `only` — cannot drop root's narrowing
        { who: 'a1', powers: [lend(['space.select'], 'space/a', { only: [docsSecret] })] }, // tries to add `'secret'`
        { who: 'a2', powers: [lend(['space.select'], 'space/a', { only: [hostA] })] }, // adds second kind `'host'`
        { who: 'a3', powers: [lend(['space.select'], 'space/a', { only: [cmdRead] })] }, // adds third kind `'command'`
      ],
      declaredWords: NAMLU_WORDS,
    })
    expect(multiHop.can('space.select', 'space/a', t0)).toBe(false)
    // Missing any of the 3 accumulated kinds returns `[]`
    expect(multiHop.only('space.select', 'space/a', t0, ['path'])).toEqual([])
    expect(multiHop.only('space.select', 'space/a', t0, ['path', 'host'])).toEqual([])
    expect(multiHop.only('space.select', 'space/a', t0, ['command', 'host'])).toEqual([])
    const all3 = multiHop.only('space.select', 'space/a', t0, ['command', 'host', 'path'])
    expect(all3).toHaveLength(1)
    expect(all3[0]).toEqual([cmdRead, hostA, docsHelp, docsSecret])
    expect(isMeant(all3, { command: 'read', host: 'a.example', path: 'docs' })).toBe(true)
    expect(isMeant(all3, { command: 'read', host: 'a.example', path: 'secret' })).toBe(false)
    expect(isMeant(all3, { command: 'read', host: 'a.example', path: 'help' })).toBe(false)
    expect(isMeant(all3, { command: 'write', host: 'a.example', path: 'docs' })).toBe(false)
    expect(isMeant(all3, { command: 'read', host: 'b.example', path: 'docs' })).toBe(false)

    // Disjoint child narrowing leaves no value meant
    const disjoint = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['space.select'], 'space/a', { only: [docs] })],
      links: [{ who: 'a0', powers: [lend(['space.select'], 'space/a', { only: [blog] })] }],
      declaredWords: NAMLU_WORDS,
    })
    const disjointLines = disjoint.only('space.select', 'space/a', t0, ['path'])
    expect(isMeant(disjointLines, { path: 'docs' })).toBe(false)
    expect(isMeant(disjointLines, { path: 'blog' })).toBe(false)

    // 3. `mayLend` allows narrowing a plain or narrowed power, and still refuses unheld words, places, lends: 0, lend: 'once'/'never', PAGE_WORDS, device
    const plainParent = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    expect(plainParent.mayLend([lend(['space.select'], 'space/a', { only: [docs] })], t0)).toBe(true)
    expect(plainParent.mayLend([lend(['catalog.publish'], 'catalog', { only: [docs] })], t0)).toBe(true)
    expect(plainParent.mayLend([lend(['namlu.privileged'], '/', { only: [docs] })], t0)).toBe(false)
    for (const forbidden of ['vouch', 'enter', 'host', 'device']) {
      expect(plainParent.mayLend([lend([forbidden], '/', { only: [docs] })], t0)).toBe(false)
    }

    const narrowedParent = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['catalog.publish', 'space.select'], 'space/a', { only: [docs] })],
      links: [{ who: 'a0', powers: [lend(['catalog.publish', 'space.select'], 'space/a', { only: [hostA] })] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(narrowedParent.mayLend([lend(['space.select'], 'space/a', { only: [cmdRead] })], t0)).toBe(true)
    expect(narrowedParent.mayLend([lend(['space.select'], 'space/b', { only: [cmdRead] })], t0)).toBe(false)
    expect(narrowedParent.mayLend([lend(['space.delete'], 'space/a', { only: [cmdRead] })], t0)).toBe(false)
    expect(narrowedParent.mayLend([lend(['catalog.publish'], 'space/a', { only: [cmdRead] })], t0)).toBe(false) // `lend: 'once'`

    // 4. Plain power yields `[[]]`, alternative narrowed lines work as disjunction, and plain expiring leaves only the narrowed line
    const alternatives = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [
        give(['write'], 'space/a'),
        give(['space.select'], 'space/a', { until: t0 + 1_000 }), // plain, expires early
        give(['space.select'], 'space/a', { until: t0 + 5_000, only: [docs] }),
        give(['space.select'], 'space/a', { until: t0 + 5_000, only: [hostA, blog] }),
      ],
      links: [{ who: 'a0', powers: [lend(['write', 'space.select'], 'space/a')] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(alternatives.can('write', 'space/a', t0)).toBe(true)
    expect(alternatives.only('write', 'space/a', t0, [])).toEqual([[]])
    // Before t0 + 1_000: plain `space.select` holds
    expect(alternatives.can('space.select', 'space/a', t0)).toBe(true)
    expect(alternatives.only('space.select', 'space/a', t0, [])).toEqual([[]])
    // After t0 + 1_000: plain `space.select` expired, narrowed alternatives remain!
    expect(alternatives.can('space.select', 'space/a', t0 + 2_000)).toBe(false)
    expect(alternatives.only('space.select', 'space/a', t0 + 2_000, [])).toEqual([])
    expect(alternatives.only('space.select', 'space/a', t0 + 2_000, ['path'])).toEqual([[docs]])
    const both = alternatives.only('space.select', 'space/a', t0 + 2_000, ['host', 'path'])
    expect(both).toHaveLength(2)
    expect(isMeant(both, { path: 'docs' })).toBe(true)
    expect(isMeant(both, { path: 'blog' })).toBe(false)
    expect(isMeant(both, { host: 'a.example', path: 'blog' })).toBe(true)
    expect(isMeant(both, { host: 'b.example', path: 'blog' })).toBe(false)
    // Querying an undeclared app word via `only` on a narrowed `*` chain succeeds without mutating `words()`
    const narrowedStar = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/', { only: [docs] })],
      links: [{ who: 'a0', powers: [lend(['*'], 'space/a')] }],
      declaredWords: NAMLU_WORDS,
    })
    expect(narrowedStar.can('unknown.op', 'space/a', t0)).toBe(false)
    expect(narrowedStar.only('unknown.op', 'space/a', t0, ['path'])).toEqual([[docs]])
    expect(narrowedStar.words('space/a', t0)).toEqual([])
  })
})
