import { describe, expect, it } from 'vitest'
import { evaluatePowers, type ChainPowerLink, type DeclaredWords } from './chain-rights.js'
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

  it('lets powerProblem refuse Power.only, Power.modes, roles, and malformed powers without workaround', () => {
    const withOnly = { ...lend(['space.select'], 'space/1'), only: { tables: ['posts'] } } as unknown as Power
    const withModes = { ...lend(['space.select'], 'space/1'), modes: ['supervised'] } as unknown as Power
    const rootWithOnly = { ...give(['space.select'], 'space/1'), only: { tables: ['posts'] } } as unknown as Power
    const rootWithRole = give(['role:writer'], '/')

    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [rootWithOnly],
      links: [],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*only/u)

    expect(() => evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [{ who: 'agent-1', powers: [withOnly] }],
      declaredWords: NAMLU_WORDS,
    })).toThrow(/CHAIN_POWER_INVALID.*only/u)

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

    // `mayLend` refuses `only`, `modes`, empty arrays, and malformed powers
    const root = evaluatePowers({
      rootWho: 'alice',
      rootPowers: [give(['*'], '/')],
      links: [],
      declaredWords: NAMLU_WORDS,
    })
    expect(root.mayLend([withOnly], t0)).toBe(false)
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
})
