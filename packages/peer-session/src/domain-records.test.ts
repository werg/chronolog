import { admitAs, inviteOf, LOG, openTo, page, wholeCheck } from './authority-page.fixture.js'
import { signInviteRedeem } from './authority-credentials.js'
import { written } from './entries.fixture.js'
import { describe, expect, it } from 'vitest'
import { bytesToHex, NO_STEP, utf8 } from '@chronolog/canonical'
import { GUEST, USUAL_WAIT_MS, type Made, type Place } from '@chronolog/authority'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { applyAuthorityEntry, createAuthorityEntry, turnsPage, type AuthoredEntry } from './authority-fold.js'
import { AuthorityRegisters, domainUsesAt, type AuthorityApplyResult } from './authority-registers.js'
import { capable, guestLimitsOf } from './authority-asked.js'
import { deviceSubjectOf } from './authority-values.js'
import { registryAt } from './authority-names.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { bindingProgramHash } from './named-bytes.js'
import { writeStatement } from './authority-relations.js'
import { approvedFirst, onlyHere, ruleStatement } from './log-session-rules.js'
import { DEFAULT_DOMAIN_PRIVACY, GENESIS_POSITION, MAX_FACT_FUEL, finalityBinding, fuelOf } from './domain-records.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { authorityGenesisOf, finalityOf } from './log-session-genesis.js'
import { genesisLogId } from './genesis-parts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import type { DomainLogGenesis, DomainPrivacy, VerifierBinding } from './log-session-types.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { stepFacts, withPasskey } from './ordering-step.fixture.js'
import { PROGRAM_INLINE_MAX_BYTES, programRef } from './program-bodies.js'
import { ANCHOR_QUORUM_PROFILE, DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF, REDUCER_SANDBOX_PROFILE, SEQUENCE_REGISTRY, STANDARD_REGISTRY, STANDARD_USES } from './program-registry.js'
import { sequencerPolicy } from './settled-sequence.js'

/**
 * What topics set, and the relations that change it (docs/SOVEREIGN_DOMAINS.md §1, §5,
 * §6): the genesis, the relations (who may state them, seals, shapes, inline bodies), and the
 * registers' segments that `privacyAt`, `finalityAt` and `laneAt` read.
 */

const T0 = 1_000_000
const owner = createLogIdentity()
const writer = createLogIdentity()
const SEALED: DomainPrivacy = { ...DEFAULT_DOMAIN_PRIVACY, authorTime: 'sealed' }
const NOTARY: VerifierBinding = { verifier: 'anchor-quorum', policy: notaryPolicy(owner.publicKeyHex, { quietMs: 10, intervalMs: 0 }) }

/** A rule without ways, which nobody meets: `may` is sealed at `at` and below. */
const seal = (at: Place, may: string): AuthorityAssertion => ruleStatement({ at, may: [may], ways: [] })

function genesisOf(): DomainLogGenesis {
  return buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner),
    createdAtMs: T0,
    settings: { chat: { readers: { group: 'ab'.repeat(32) } } },
  }).genesis
}

/** A log where `writer` holds writer, and a function applying one fact at `t` to given registers. */
function authority() {
  const genesis = genesisOf()
  const rules = authorityGenesisOf(genesis)
  const step = (regs: AuthorityRegisters, fact: AuthoredEntry, t: number): AuthorityApplyResult =>
    applyAuthorityEntry(rules, regs, fact.said, t, wholeCheck)
  const admitted = step(AuthorityRegisters.initial(rules), createAuthorityEntry({
    logId: genesis.logId, author: owner, authorTimeMs: T0, assertions: admitAs(writer.publicKeyHex, 'writer'),
  }), T0)
  if (!admitted.ok) throw new Error(admitted.reason)
  const apply = (by: typeof owner, t: number, assertions: readonly AuthorityAssertion[], regs: AuthorityRegisters = admitted.registers): AuthorityApplyResult =>
    step(regs, createAuthorityEntry({ logId: genesis.logId, author: by, authorTimeMs: t, assertions }), t)
  /** What a fact gets that says `a` with some fields written otherwise, or left out (`undefined`). With none it has to be read. */
  const applyChanged = (a: AuthorityAssertion, t: number, changes: Readonly<Record<string, unknown>>): string => {
    const [relation, fields] = writeStatement(a)
    const said = Object.fromEntries(Object.entries({ ...fields as object, ...changes }).filter(([, v]) => v !== undefined))
    return refused(step(admitted.registers, written(owner, { logId: genesis.logId, domain: 'authority', at: t, says: [{ relation, value: said }] }), t))
  }
  return { genesis, base: admitted.registers, apply, applyChanged }
}

/** The registers after an accepted fact; a refusal fails the assertion with its code. */
const ok = (r: AuthorityApplyResult): AuthorityRegisters => {
  expect(r.ok ? 'ok' : `${r.code}: ${r.reason}`).toBe('ok')
  return (r as Extract<AuthorityApplyResult, { ok: true }>).registers
}
const refused = (r: AuthorityApplyResult): string => (r.ok ? 'ok' : r.code)
/** How a row came about that the owner said then: by their own power, the one over everything. */
const madeByOwner = (regs: AuthorityRegisters, atMs: number): Made => ({ key: owner.id, atMs, by: [...regs.powers.values()].filter(({ may }) => may.includes('*')).map(({ id }) => id) })

// The least authorize hook the pinned profile compiles: no imports, `memory`, `alloc(n) -> 0` and

describe('genesis', () => {
  it('states the settings and the program of rights, and round-trips through its id and the wire', () => {
    const genesis = genesisOf()
    expect(genesisLogId(genesis)).toBe(genesis.logId)
    const back = decodeLogWire(encodeLogWire(genesis)) as DomainLogGenesis
    expect(back).toEqual(genesis)
    expect(genesisLogId(back)).toBe(genesis.logId)
    // Any field changes the id: what a topic sets, who judges rights, the grants
    const sealed = { ...back, settings: { ...back.settings, '/': { ...back.settings['/']!, authorTime: 'sealed' as const } } }
    expect(genesisLogId(sealed)).not.toBe(genesis.logId)
    expect(genesisLogId({ ...back, rights: programRef(utf8('another')) })).not.toBe(genesis.logId)
    expect(genesisLogId({ ...back, powers: [] })).not.toBe(genesis.logId)
  })

  it('refuses a field it does not know, an invalid fact fuel and a malformed privacy, at creation and in the genesis check', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const base = { creator: owner, creatorAccountId: 'owner' }
    await expect(createLog(service, { ...base, settings: { '/': { lane: 'settled-sequence' } as never } })).rejects.toThrow('OPTION_UNKNOWN')
    for (const factFuel of [0, -5, 1.5, MAX_FACT_FUEL + 1]) {
      await expect(createLog(service, { ...base, settings: { '/': { limits: { fuel: factFuel } } } })).rejects.toThrow('SETTINGS_INVALID: /: limits.fuel')
    }
    await expect(createLog(service, { ...base, settings: { '/': { readers: { group: 'team' } } } })).rejects.toThrow('SETTINGS_INVALID: /: readers are')
    await expect(createLog(service, { ...base, settings: { '/': { limits: { fuel: MAX_FACT_FUEL } } } })).resolves.toHaveProperty('logId')
    // A genesis built by hand (its id recomputed) is checked again when a service opens it
    const { genesis } = buildLogGenesis({ ...base, createdAtMs: Date.now() })
    const forge = (root: object, more: object = {}): DomainLogGenesis => {
      const body = { ...genesis, seed: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), settings: { ...genesis.settings, '/': { ...genesis.settings['/']!, ...root }, ...more } }
      return { ...body, logId: genesisLogId(body) }
    }
    await expect(service.openLog({ genesis: forge({ lane: 'settled-sequence' }) })).rejects.toThrow('SETTINGS_INVALID: /: malformed settings')
    await expect(service.openLog({ genesis: forge({ limits: { fuel: MAX_FACT_FUEL + 1 } }) })).rejects.toThrow('SETTINGS_INVALID: /: limits.fuel')
    // A verifier the standard registry does not name, or one the domain does not list
    await expect(service.openLog({ genesis: forge({ order: { verifier: 'bft-qc', policy: 'none' } }) })).rejects.toThrow('REGISTRY_NAME_UNKNOWN')
    await expect(service.openLog({ genesis: forge({ order: { verifier: 'wasm-native', policy: 'none' } }) })).rejects.toThrow('REGISTRY_NAME_UNKNOWN')
    await expect(service.openLog({ genesis: forge({ allows: ['wasm-native'] }) })).rejects.toThrow('REGISTRY_NAME_UNLISTED')
    await expect(service.openLog({ genesis: forge({ order: { verifier: 'Bad Name', policy: 'none' } }) })).rejects.toThrow('SETTINGS_INVALID: /: unknown verifier')
    const unknownRights = { ...genesis, rights: programRef(utf8('another')) }
    await expect(service.openLog({ genesis: { ...unknownRights, logId: genesisLogId(unknownRights) } })).rejects.toThrow('RIGHTS_UNKNOWN')
    // The root says what it allows, and it and the rules who orders: without that there is no id
    await expect(service.openLog({ genesis: forge({ allows: undefined }) })).rejects.toThrow('SETTINGS_INVALID: /: the root says what it allows')
    for (const name of ['/', 'authority']) await expect(service.openLog({ genesis: { ...genesis, settings: { ...genesis.settings, [name]: { allows: [...STANDARD_USES] } } } })).rejects.toThrow('GENESIS_INVALID')
    for (const [name, own] of [['notes', {}], ['notes', { authorTime: 'sealed' }], ['authority', { ...genesis.settings['authority'], readers: 'public' }]] as const) {
      await expect(service.openLog({ genesis: forge({}, { [name]: own }) })).rejects.toThrow(`SETTINGS_INVALID: ${name}`)
    }
    await expect(service.openLog({ genesis: forge({}, { notes: { readers: 'public' } }) })).resolves.toHaveProperty('logId')
    await expect(service.openLog({ genesis: forge({}) })).resolves.toHaveProperty('logId')
  })
})

describe('domain relations', () => {
  it('readers and times: an admin changes them from the next author time; a writer, a sealed domain, a name that begins none and a malformed value are refused', () => {
    const { apply, applyChanged } = authority()
    const t = T0 + 500, sealTimes = (topic: string): AuthorityAssertion => ({ relation: 'settings', topic, authorTime: 'sealed' })
    const regs = ok(apply(owner, t, [sealTimes('/')]))
    expect(regs.domainPrivacy.get('/')).toEqual([{ from: GENESIS_POSITION, privacy: DEFAULT_DOMAIN_PRIVACY }, { from: t + 1, privacy: SEALED }])
    expect(refused(apply(writer, t, [sealTimes('/')]))).toBe('AUTHORITY_UNAUTHORIZED')
    const sealed = ok(apply(owner, t, [seal('chat', 'settings.readers')]))
    expect(refused(apply(owner, t + 1, [sealTimes('chat')], sealed))).toBe('AUTHORITY_SEALED')
    // The seal is the place's: the one above it, and another setting, stay open
    expect(refused(apply(owner, t + 1, [sealTimes('/')], sealed))).toBe('ok')
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: 'chat', order: NOTARY }], sealed))).toBe('ok')
    // One at `/` holds for all below it, and leaves another setting open
    const all = ok(apply(owner, t, [seal('/', 'settings.readers')]))
    for (const topic of ['/', 'chat']) expect(refused(apply(owner, t + 1, [sealTimes(topic)], all))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: '/', order: NOTARY }], all))).toBe('ok')
    for (const topic of ['nope', 'chat/board']) expect(refused(apply(owner, t, [sealTimes(topic)]))).toBe('AUTHORITY_UNKNOWN_DOMAIN')
    expect(refused(apply(owner, t, [sealTimes('authority')]))).toBe('AUTHORITY_MALFORMED')
    expect(applyChanged(sealTimes('/'), t, {})).toBe('ok')
    // Said with nothing it changes nothing, and nothing goes that isn't a setting
    expect(applyChanged(sealTimes('/'), t, { authorTime: undefined })).toBe('ok')
    for (const bad of [{ authorTime: 'hidden' }, { authorTime: null }, { readers: { group: 'team' } }, { author: 'pseudonym' }, { limits: {} }, { limits: { cpu: 1 } }, { rulesMs: 0 }]) {
      expect([bad, applyChanged(sealTimes('/'), t, bad)]).toEqual([bad, 'AUTHORITY_MALFORMED'])
    }
  })

  it('what a topic leaves out follows the one above it, also when that changes; what it says itself stays, and null takes it back', () => {
    const { apply, base } = authority(), group = 'ab'.repeat(32)
    const now = (regs: AuthorityRegisters, domain: string) => ({ privacy: regs.domainPrivacy.get(domain)!.at(-1)!.privacy, rulesMs: regs.domainFinality.get(domain)!.at(-1)!.rulesMs, limits: regs.domains.get(domain)!.limits })
    let t = T0 + 500, regs = base
    const say = (by: Omit<Extract<AuthorityAssertion, { relation: 'settings' }>, 'relation'>) => { regs = ok(apply(owner, t += 10, [{ relation: 'settings', ...by }], regs)) }
    expect(now(regs, 'chat')).toEqual({ privacy: { content: { group }, authorTime: 'shown' }, rulesMs: undefined, limits: {} })
    say({ topic: '/', order: NOTARY, authorTime: 'sealed', rulesMs: 5000, limits: { fuel: 900, guests: { perKey: 5 } } })
    expect(now(regs, 'chat')).toEqual({ privacy: { content: { group }, authorTime: 'sealed' }, rulesMs: 5000, limits: { fuel: 900, guests: { perKey: 5 } } })
    expect(regs.domainFinality.get('chat')!.at(-1)).toEqual({ from: t + 1, verifier: NOTARY, by: { step: { ...NO_STEP } }, rulesMs: 5000 })
    // The rules have their own order, and go by nobody's limits but the root's
    expect(regs.domainFinality.get('authority')!.length).toBe(1)
    say({ topic: 'chat', authorTime: 'shown', rulesMs: 70, limits: { fuel: 100 } })
    say({ topic: '/', authorTime: 'sealed', rulesMs: 6000, limits: { fuel: 800 } })
    expect(now(regs, 'chat')).toEqual({ privacy: { content: { group }, authorTime: 'shown' }, rulesMs: 70, limits: { fuel: 100, guests: { perKey: 5 } } })
    expect(now(regs, '/')).toEqual({ privacy: SEALED, rulesMs: 6000, limits: { fuel: 800, guests: { perKey: 5 } } })
    // (and how it was last said there: whoever governs above changed nothing of it)
    expect(regs.settings.get('chat')).toEqual({ readers: { group }, authorTime: 'shown', rulesMs: 70, limits: { fuel: 100 }, made: madeByOwner(regs, t - 10) })
    say({ topic: 'chat', rulesMs: null, limits: { fuel: null } })
    expect(now(regs, 'chat')).toMatchObject({ rulesMs: 6000, limits: { fuel: 800, guests: { perKey: 5 } } })
    say({ topic: '/', rulesMs: null, limits: { fuel: null, guests: null } })
    expect([now(regs, '/'), now(regs, 'chat')]).toMatchObject([{ rulesMs: undefined, limits: {} }, { rulesMs: undefined, limits: {} }])
  })

  it('limits and what is allowed only get tighter on the way down: more is refused, and less above counts below at once', () => {
    const { apply, base } = authority(), t = T0 + 500, two = [...STANDARD_USES].sort().slice(0, 3)
    const limits = (topic: string, limits: { fuel?: number | null; guests?: { perKey?: number; windowMs?: number } }): AuthorityAssertion => ({ relation: 'settings', topic, limits })
    const from = ok(apply(owner, t, [limits('/', { fuel: 900, guests: { perKey: 5, windowMs: 60_000 } })], base))
    for (const wider of [{ fuel: 901 }, { guests: { perKey: 6 } }, { guests: { windowMs: 59_999 } }]) expect([wider, refused(apply(owner, t + 1, [limits('chat', wider)], from))]).toEqual([wider, 'SETTINGS_WIDER'])
    const tight = ok(apply(owner, t + 1, [limits('chat', { fuel: 900, guests: { perKey: 4, windowMs: 90_000 } })], from))
    expect(tight.domains.get('chat')!.limits).toEqual({ fuel: 900, guests: { perKey: 4, windowMs: 90_000 } })
    const less = ok(apply(owner, t + 2, [limits('/', { fuel: 300, guests: { perKey: 2 } })], tight))
    expect(less.domains.get('chat')!.limits).toEqual({ fuel: 300, guests: { perKey: 2, windowMs: 90_000 } })
    // What it said itself counts again once there is room for it
    expect(ok(apply(owner, t + 3, [limits('/', { fuel: 2000 })], less)).domains.get('chat')!.limits).toMatchObject({ fuel: 900 })
    // The root isn't below anything
    expect(refused(apply(owner, t + 1, [limits('/', { fuel: MAX_FACT_FUEL })], from))).toBe('ok')
    // What is allowed goes the same way, and never without the verifier in force, here or below
    const names = ['anchor-quorum', ...two].sort().filter((n, i, all) => all.indexOf(n) === i)
    const few = ok(apply(owner, t + 1, [{ relation: 'settings', topic: '/', allows: names }], base))
    expect(domainUsesAt(few, 'chat', t + 2)).toEqual(names)
    expect(domainUsesAt(few, 'chat', t + 1)).toEqual(STANDARD_USES)
    const missing = [...STANDARD_USES].find(name => !names.includes(name))!
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: 'chat', allows: [...names, missing].sort() }], few))).toBe('SETTINGS_WIDER')
    const own = ok(apply(owner, t + 2, [{ relation: 'settings', topic: 'chat', allows: names }], few))
    expect(domainUsesAt(ok(apply(owner, t + 3, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum'] }], own)), 'chat', t + 4)).toEqual(['anchor-quorum'])
  })

  it('a seal keeps what holds in a domain, whatever changes above it, and nobody holds up the topic above with it but where less there would reach it', () => {
    const { apply, base } = authority(), t = T0 + 500, group = 'ab'.repeat(32), low = [...STANDARD_USES].filter(name => name !== 'wasm-native')
    const parts = ['settings.order', 'settings.readers', 'settings.limits', 'settings.allows'] as const
    const holds = (regs: AuthorityRegisters, domain: string) => { const { verifier } = regs.domainFinality.get(domain)!.at(-1)!; return [verifier, regs.domainPrivacy.get(domain)!.at(-1)!.privacy, fuelOf(regs.domains.get(domain)!.limits), guestLimitsOf(regs, domain).perKey, domainUsesAt(regs, domain, t + 9)] }
    const sealed = ok(apply(owner, t, parts.map(action => seal('chat', action)), base)), was = holds(base, 'chat')
    expect(holds(sealed, 'chat')).toEqual(was)
    // No new stretch of its finality begins with that
    expect(sealed.domainFinality.get('chat')).toEqual([{ ...base.domainFinality.get('chat')![0]!, own: true, rulesMs: 1 }])
    const say = (more: object, topic = '/'): AuthorityAssertion => ({ relation: 'settings', topic, ...more })
    const changed = ok(apply(owner, t + 1, [say({ order: NOTARY, authorTime: 'sealed', rulesMs: 5000, limits: { fuel: 2_000_000, guests: { perKey: 90 } } })], sealed))
    expect([holds(changed, 'chat'), changed.domainFinality.get('chat')!.length]).toEqual([was, 1])
    expect(holds(changed, '/')).toEqual([NOTARY, SEALED, 2_000_000, 90, STANDARD_USES])
    // Without the seal it follows
    expect(holds(ok(apply(owner, t + 1, [say({ order: NOTARY, authorTime: 'sealed' })], base)), 'chat').slice(0, 2)).toEqual([NOTARY, { content: { group }, authorTime: 'sealed' }])
    for (const less of [{ limits: { fuel: 5 } }, { limits: { guests: { perKey: 1 } } }, { allows: low }]) {
      expect([less, refused(apply(owner, t + 1, [say(less)], sealed)), refused(apply(owner, t + 1, [say(less)], base))]).toEqual([less, 'AUTHORITY_SEALED', 'ok'])
    }
    for (const own of [{ order: NOTARY }, { authorTime: 'sealed' }, { limits: { fuel: 5 } }, { rulesMs: 5000 }, { allows: low }]) expect([own, refused(apply(owner, t + 1, [say(own, 'chat')], sealed))]).toEqual([own, 'AUTHORITY_SEALED'])
  })

  it('a domain begins later: from the setting on, empty, by whoever governs, where nothing is at or below its name', () => {
    const { apply, base } = authority(), t = T0 + 500, group = 'ab'.repeat(32)
    const say = (topic: string, own: object): AuthorityAssertion => ({ relation: 'settings', topic, ...own }), bind = (...topics: string[]): AuthorityAssertion => ({ relation: 'bind', topics, module: programRef(utf8('p')), exportName: 'default', imports: {}, builtins: {}, initialState: null, interpreter: DEFAULT_INTERPRETER })
    const regs = ok(apply(owner, t, [say('team/ledger', { order: NOTARY, limits: { fuel: 700 } })]))
    expect(regs.domainFinality.get('team/ledger')).toEqual([{ from: t, verifier: NOTARY, by: { step: { ...NO_STEP } }, own: true }])
    expect(regs.domainPrivacy.get('team/ledger')).toEqual([{ from: t, privacy: DEFAULT_DOMAIN_PRIVACY }])
    expect([regs.domains.get('team/ledger')!.limits, regs.began.records.map(d => d.domain)]).toEqual([{ fuel: 700 }, ['/', 'chat', 'team/ledger']])
    // The name is in the new domain from then on, and was in the one above before
    expect(['team/ledger/account/x', 'team/ledger', 'team', 'team/other', 'chat/x'].map(name => [regs.domainOf(name, t - 1), regs.domainOf(name, t), regs.domainOf(name)])).toEqual([
      ['/', 'team/ledger', 'team/ledger'], ['/', 'team/ledger', 'team/ledger'], ['/', '/', '/'], ['/', '/', '/'], ['chat', 'chat', 'chat'],
    ])
    expect([regs.templateOf('team/ledger/account/x'), regs.templateOf('team/other/x')]).toEqual(['team/ledger/*/*', 'team/*/*'])
    // The same in the registers a checkpoint carries
    const read = AuthorityRegisters.fromRecord(regs.toRecord())
    expect([read.domainOf('team/ledger/x', t - 1), read.domainOf('team/ledger/x'), read.began.get('team/ledger')]).toEqual(['/', 'team/ledger', regs.began.get('team/ledger')])
    // It changes like any other, and is known by how it began
    const later = ok(apply(owner, t + 5, [say('team/ledger', { authorTime: 'sealed', rulesMs: 70 })], regs))
    expect([later.domainFinality.get('team/ledger')!.map(s => s.from), later.domainPrivacy.get('team/ledger')!.map(s => s.from), later.began.get('team/ledger')!.privacy]).toEqual([[t, t + 6], [t, t + 6], DEFAULT_DOMAIN_PRIVACY])

    const bound = ok(apply(owner, t, [bind('shop'), bind('team/ledger/book'), bind('account/*')]))
    for (const [topic, own, code] of [
      ['team/ledger', { order: NOTARY }, 'DOMAIN_NAME_TAKEN'], ['team', { order: NOTARY }, 'DOMAIN_NAME_TAKEN'], ['shop', { order: NOTARY }, 'DOMAIN_NAME_TAKEN'], ['account', { order: NOTARY }, 'DOMAIN_NAME_TAKEN'], ['account/x', { order: NOTARY }, 'DOMAIN_NAME_TAKEN'],
      ['shop/till', { order: NOTARY }, 'ok'], ['notes', { readers: { group } }, 'ok'], ['notes', { readers: { group: 'cd'.repeat(32) } }, 'ok'], ['notes', { limits: { fuel: 5 } }, 'AUTHORITY_UNKNOWN_DOMAIN'], ['notes', {}, 'AUTHORITY_UNKNOWN_DOMAIN'],
      ['notes', { order: NOTARY, limits: { fuel: MAX_FACT_FUEL } }, 'SETTINGS_WIDER'], ['notes', { order: NOTARY, allows: ['wasm-native'] }, 'REGISTRY_NAME_UNLISTED'], ['votes/notes', { order: NOTARY }, 'AUTHORITY_MALFORMED'], ['notes/', { order: NOTARY }, 'AUTHORITY_MALFORMED'],
    ] as const) expect([topic, own, refused(apply(owner, t + 1, [say(topic, own)], bound))]).toEqual([topic, own, code])
    // What is above a domain can't begin one either: the names below would be in another
    expect(refused(apply(owner, t + 1, [say('team', { order: NOTARY })], regs))).toBe('DOMAIN_NAME_TAKEN')
    expect(refused(apply(writer, t, [say('notes', { order: NOTARY })], base))).toBe('AUTHORITY_UNAUTHORIZED')
    // A binding goes where the name is by then
    expect(ok(apply(owner, t + 1, [bind('team/ledger/book')], regs)).bindingOf('team/ledger/book')!.domain).toBe('team/ledger')
  })

  it('settings on game/* are those of each game: whoever may introduce one begins it, and each is a domain by name', () => {
    const { apply, base } = authority(), t = T0 + 500, OPEN: VerifierBinding = { verifier: 'anchor-quorum', policy: 'none' }
    const say = (topic: string, own: object = {}): AuthorityAssertion => ({ relation: 'settings', topic, ...own })
    // Without them nobody begins one with nothing of its own to say
    expect(refused(apply(owner, t, [say('game/7')], base))).not.toBe('ok')
    const regs = ok(apply(owner, t, [say('game/*', { order: OPEN, limits: { fuel: 900 } })], base))
    expect([regs.began.records.map(d => d.domain), regs.domainOf('game/7'), regs.domainOf('game/7/board')]).toEqual([['/', 'chat'], '/', '/'])
    const seven = ok(apply(writer, t + 1, [say('game/7')], regs))
    expect(seven.domainFinality.get('game/7')).toEqual([{ from: t + 1, verifier: OPEN, by: { step: { ...NO_STEP } } }])
    expect([seven.began.records.map(d => d.domain), seven.domainOf('game/7/board'), seven.domainOf('game/8'), seven.domains.get('game/7')!.limits]).toEqual([['/', 'chat', 'game/7'], 'game/7', '/', { fuel: 900 }])
    // Said again it changes nothing, whoever says so
    expect(ok(apply(owner, t + 2, [say('game/7')], seven)).domainFinality.get('game/7')).toEqual(seven.domainFinality.get('game/7'))
    // What holds for all of them follows; settings of its own are for whoever governs
    const less = ok(apply(owner, t + 3, [say('game/*', { limits: { fuel: 300 } })], seven))
    expect(less.domains.get('game/7')!.limits).toEqual({ fuel: 300 })
    expect([refused(apply(writer, t + 3, [say('game/7', { limits: { fuel: 5 } })], seven)), refused(apply(writer, t + 3, [say('game/8', { order: NOTARY })], seven)), refused(apply(owner, t + 3, [say('game/8', { order: NOTARY })], seven))]).toEqual(['AUTHORITY_UNAUTHORIZED', 'AUTHORITY_UNAUTHORIZED', 'ok'])
    expect(refused(apply(owner, t + 3, [say('game/8', { limits: { fuel: 901 } })], seven))).toBe('SETTINGS_WIDER')
  })

  it('settings on game/* that come later hold for each game that began before, but for what it says itself, and never change who orders one', () => {
    const { apply, base } = authority(), t = T0 + 500, OPEN: VerifierBinding = { verifier: 'anchor-quorum', policy: 'none' }
    const say = (topic: string, own: object = {}): AuthorityAssertion => ({ relation: 'settings', topic, ...own })
    const two = ok(apply(owner, t, [say('game/1', { readers: 'public' }), say('game/2', { order: OPEN, limits: { fuel: 100 } }), say('game/2/hall', { readers: 'public' })], base))
    const regs = ok(apply(owner, t + 1, [say('game/*', { order: NOTARY, authorTime: 'sealed', limits: { fuel: 900 } })], two))
    const now = (domain: string) => [regs.domainFinality.get(domain)!.map(s => [s.from, s.verifier]), regs.domainPrivacy.get(domain)!.at(-1)!.privacy.authorTime, regs.domains.get(domain)!.limits]
    expect(now('game/1')).toEqual([[[t, base.domains.get('/')!.finality], [t + 2, NOTARY]], 'sealed', { fuel: 900 }])
    expect([now('game/2'), now('game/2/hall')]).toEqual([[[[t, OPEN]], 'sealed', { fuel: 100 }], [[[t, OPEN]], 'sealed', { fuel: 100 }]])
    expect([regs.domainOf('game/1/x'), regs.began.get('game/*'), regs.began.all.map(d => d.domain)]).toEqual(['game/1', undefined, ['authority', '/', 'chat', 'game/1', 'game/2', 'game/2/hall']])
    const ordered = finalityBinding(sequencerPolicy(orderingKeyOf(createLogIdentity()).publicKeyHex, { windowMs: 1000 })), listed = ok(apply(owner, t + 1, [
      { relation: 'registry_entry', at: '/', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! }, say('/', { allows: [...STANDARD_USES, 'sequencer'].sort() })], two))
    expect(refused(apply(owner, t + 3, [say('game/*', { order: ordered })], listed))).toBe('SIGNERS_BY_STEP')
    expect(refused(apply(owner, t + 3, [say('hall/*', { order: ordered })], listed))).toBe('ok')
  })

  it('every domain is closed past a change of the rules, but not past the beginning of another', () => {
    const { apply, base, genesis } = authority(), t = T0 + 500, begins: AuthorityAssertion = { relation: 'settings', topic: 'notes', readers: 'public' }
    const turns = (at: number, ...assertions: AuthorityAssertion[]): boolean => {
      const first = ok(apply(owner, t, [begins], base)), entry = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: at, assertions }).said
      return turnsPage(entry, new Set(['owner']), ok(apply(owner, at, assertions, at === t ? base : first)))
    }
    expect([turns(t, begins), turns(t, begins, ...admitAs(createLogIdentity().publicKeyHex, 'writer'))]).toEqual([false, false])
    expect([turns(t, begins, { relation: 'settings', topic: '/', authorTime: 'sealed' }), turns(t + 1, { ...begins, authorTime: 'sealed' }), turns(t, { ...begins, topic: 'notes/*' })]).toEqual([true, true, true])
  })

  it('every domain is closed past whoever comes to vote by an invitation or by the answer to their request, and past nobody else who comes so', () => {
    const turns = (role: string, asks: boolean): readonly boolean[] => {
      const p = page(), link = createLogIdentity(), eve = createLogIdentity()
      if (asks) p.ok(p.owner, [ruleStatement(approvedFirst('every'))])
      else p.ok(p.owner, [{ relation: 'invite', publicKeyHex: link.publicKeyHex, people: 1, until: p.now() + 1e9, gives: [openTo(GUEST, role)] }])
      const inviteId = asks ? '' : inviteOf(p.regs(), link.publicKeyHex)
      const redeem = (): AuthorityAssertion => ({ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(link.signingSeed, { logId: LOG, inviteId, deviceHex: eve.publicKeyHex }) })
      expect(p.join(eve, 'eve', asks ? [] : [redeem()])).toMatchObject({ ok: true })
      if (asks) p.ok(p.owner, [{ relation: 'answer_join', key: eve.id, yes: true, gives: [openTo(GUEST, role)] }])
      const { entry } = p.history.at(-1)!
      return [new Set(['anchor']), new Set<string>()].map(voting => turnsPage(entry, voting, p.regs()))
    }
    for (const asks of [false, true]) expect([asks, turns('admin', asks), turns('reader', asks)]).toEqual([asks, [true, false], [false, false]])
  })

  it('the order: an admin changes how a domain becomes final; a writer, a seal and a malformed policy are refused', () => {
    const { apply, applyChanged, genesis } = authority()
    const t = T0 + 700
    const regs = ok(apply(owner, t, [{ relation: 'settings', topic: '/', order: NOTARY }]))
    expect(regs.domainFinality.get('/')!.at(-1)).toEqual({ from: t + 1, verifier: NOTARY, by: { step: { ...NO_STEP } }, own: true })
    expect(finalityOf(regs, '/', t)?.keys).toEqual([])
    expect(finalityOf(regs, '/', t + 1)?.keys).toEqual([owner.id])
    // The authority domain's own finality rotates the same way
    expect(ok(apply(owner, t, [{ relation: 'settings', topic: 'authority', order: NOTARY }])).domainFinality.get('authority')!.length).toBe(2)
    expect(refused(apply(writer, t, [{ relation: 'settings', topic: '/', order: NOTARY }]))).toBe('AUTHORITY_UNAUTHORIZED')
    const sealed = ok(apply(owner, t, [seal('/', 'settings.order')]))
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: '/', order: NOTARY }], sealed))).toBe('AUTHORITY_SEALED')
    // A name that begins none yet begins one with it (below)
    expect(ok(apply(owner, t, [{ relation: 'settings', topic: 'nope', order: NOTARY }])).domainFinality.get('nope')).toEqual([{ from: t, verifier: NOTARY, by: { step: { ...NO_STEP } }, own: true }])
    // A name the registry lacks is refused when applied, a malformed binding when decoded
    expect(refused(apply(owner, t, [{ relation: 'settings', topic: '/', order: { verifier: 'bft-qc', policy: 'none' } }]))).toBe('REGISTRY_NAME_UNKNOWN')
    const finality: AuthorityAssertion = { relation: 'settings', topic: '/', order: NOTARY }
    expect(applyChanged(finality, t, {})).toBe('ok')
    for (const bad of [
      { verifier: 'Bft QC', policy: 'none' },
      { verifier: 'anchor-quorum', policy: { signers: {} } },
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['writer'] } } },
      { verifier: 'anchor-quorum', policy: { signers: { holders: ['govern'] }, quorum: 0 } },
      { verifier: 'anchor-quorum', policy: { signers: { holders: ['govern'] }, extra: true } },
      { verifier: 'anchor-quorum', policy: 'none', extra: true },
      // Tolerated equivocators are a non-negative integer (settlementPolicyProblem)
      { verifier: 'anchor-quorum', policy: { signers: { holders: ['govern'] }, equivocators: -1 } },
      { verifier: 'anchor-quorum', policy: { signers: { holders: ['govern'] }, equivocators: 1.5 } },
    ]) {
      expect(applyChanged(finality, t, { order: bad })).toBe('AUTHORITY_MALFORMED')
    }
    expect(genesis.settings['/']!.order!.verifier).toBe('anchor-quorum')
    // A committee binding declares its tolerated equivocators (floor((4 - 1) / 3) = 1 of four) and is accepted
    const committee = { verifier: 'anchor-quorum', policy: committeePolicy([owner, writer, createLogIdentity(), createLogIdentity()].map(k => k.publicKeyHex), 'majority') } as const
    const bound = ok(apply(owner, t, [{ relation: 'settings', topic: '/', order: committee }]))
    expect((bound.domainFinality.get('/')!.at(-1)!.verifier.policy as { equivocators?: number }).equivocators).toBe(1)
  })

  it('registries: a binding names a finality entry the domain lists, resolved where it starts; a rotation keeps the old ref for the old position; seals freeze both', () => {
    const { apply } = authority()
    const t = T0 + 800
    const other = programRef(utf8('another build of the anchor-quorum verifier'))
    const rotated = programRef(utf8('a third build'))
    // A new finality entry; a name of another kind, or none at all, is no verifier
    const regs = ok(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'finality', name: 'aq-2', ref: other, profile: ANCHOR_QUORUM_PROFILE }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: '/', order: { verifier: 'wasm-native', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNKNOWN')
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: '/', order: { verifier: 'no-such', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNKNOWN')
    // An entry keeps its kind
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'aq-2', ref: other, profile: 'x' }], regs))).toBe('AUTHORITY_MALFORMED')
    // A domain lists every standard name until it lists its own: a new entry is unlisted
    expect(domainUsesAt(regs, '/', t + 1)).toEqual(STANDARD_USES)
    expect(refused(apply(owner, t + 1, [{ relation: 'settings', topic: '/', order: { verifier: 'aq-2', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNLISTED')
    // Once the domain lists its names, a binding names only a listed one
    const listed = ok(apply(owner, t + 1, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'wasm-native'] }], regs))
    expect(domainUsesAt(listed, '/', t + 2)).toEqual(['anchor-quorum', 'wasm-native'])
    expect(domainUsesAt(listed, '/', t + 1)).toEqual(STANDARD_USES)
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: '/', order: { verifier: 'aq-2', policy: 'none' } }], listed))).toBe('REGISTRY_NAME_UNLISTED')
    // A list must name entries that exist, and keep the verifier in force
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'no-such'] }], listed))).toBe('REGISTRY_NAME_UNKNOWN')
    // One encoding per set: names ascending and distinct
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: '/', allows: ['wasm-native', 'anchor-quorum'] }], listed))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'anchor-quorum'] }], listed))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t + 2, [{ relation: 'settings', topic: '/', allows: ['aq-2'] }], listed))).toBe('REGISTRY_NAME_UNLISTED')
    expect(refused(apply(writer, t + 2, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'aq-2'] }], listed))).toBe('AUTHORITY_UNAUTHORIZED')
    const both = ok(apply(owner, t + 2, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'aq-2'] }], listed))
    const bound = ok(apply(owner, t + 3, [{ relation: 'settings', topic: '/', order: { verifier: 'aq-2', policy: 'none' } }], both))
    expect(bound.domainFinality.get('/')!.at(-1)).toEqual({ from: t + 4, verifier: { verifier: 'aq-2', policy: 'none' }, by: { step: { ...NO_STEP } }, own: true })
    // Rotating the entry leaves the ref that held at every earlier position
    const later = ok(apply(owner, t + 10, [{ relation: 'registry_entry', at: '/', registry: 'finality', name: 'aq-2', ref: rotated, profile: ANCHOR_QUORUM_PROFILE }], bound))
    expect(registryAt(later, 'aq-2', t + 4, '/')?.ref).toBe(other)
    expect(registryAt(later, 'aq-2', t + 11, '/')?.ref).toBe(rotated)
    // The standard entries hold from the genesis until a log rotates one
    expect(registryAt(later, 'anchor-quorum', t, '/')?.ref).toBe(STANDARD_REGISTRY.get('anchor-quorum')!.ref)
    // Seals: a sealed entry never rotates, a sealed list never changes (and nothing lifts a seal)
    const sealed = ok(apply(owner, t + 11, [seal('/', 'registry:aq-2'), seal('/', 'settings.allows')], later))
    expect(refused(apply(owner, t + 12, [{ relation: 'registry_entry', at: '/', registry: 'finality', name: 'aq-2', ref: other, profile: ANCHOR_QUORUM_PROFILE }], sealed))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t + 12, [{ relation: 'settings', topic: '/', allows: ['anchor-quorum', 'aq-2', 'wasm-native'] }], sealed))).toBe('AUTHORITY_SEALED')
    // The nearest accepted change: an unsealed entry still rotates
    ok(apply(owner, t + 12, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'wasm-native', ref: other, profile: 'wasm-native/v1' }], sealed))
  })

  it('no program is ever bound in the authority domain, whatever its topic is called', () => {
    const { apply } = authority()
    const t = T0 + 840, module = programRef(utf8('export default {}'))
    const program = { module, exportName: 'default', imports: {}, builtins: {}, initialState: null }
    const bind = (topic: string) => ({ relation: 'bind' as const, topics: [topic], ...program })
    for (const topic of ['authority', 'authority/steps', 'votes/steps', '/', '/steps', 'steps/']) expect(refused(apply(owner, t, [bind(topic)]))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t, [{ relation: 'settings', topic: 'authority', allows: [...STANDARD_USES].sort() }]))).toBe('AUTHORITY_MALFORMED')
    // Nor does a rebind bring one there
    const from = { programHash: 'ab'.repeat(32), revision: 0 }
    expect(refused(apply(owner, t, [{ relation: 'rebind', topics: ['authority/steps'], module, exportName: 'default', imports: {}, builtins: {}, from }]))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t, [bind('steps')]))).toBe('ok')
  })

  it('interpreters: a binding runs under a listed interpreter entry, pinned to its ref where the binding lands; the resolved ref is part of the program hash', () => {
    const { apply, applyChanged } = authority()
    const t = T0 + 850
    const module = programRef(utf8('export default {}'))
    const other = programRef(utf8('another reducer runtime build'))
    const bind = (interpreter?: string) => ({ relation: 'bind' as const, topics: ['list'], module, exportName: 'default', imports: {}, builtins: {}, initialState: null,
      ...(interpreter !== undefined ? { interpreter } : {}) })
    const hashUnder = (interpreterRef: string) => bindingProgramHash({ module, exportName: 'default', imports: {}, builtins: {}, interpreterRef })
    // The default interpreter is the standard QuickJS entry
    const bound = ok(apply(owner, t, [bind()]))
    expect(bound.bindings.get('list')).toMatchObject({ interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, programHash: hashUnder(QUICKJS_INTERPRETER_REF), revision: 0 })
    // A name that is no entry, or an entry of another kind, is no interpreter; a new entry is unlisted until the domain lists it
    expect(refused(apply(owner, t, [bind('no-such')]))).toBe('REGISTRY_NAME_UNKNOWN')
    expect(refused(apply(owner, t, [bind('anchor-quorum')]))).toBe('REGISTRY_NAME_UNKNOWN')
    const entry = ok(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'interpreter', name: 'other-js', ref: other, profile: REDUCER_SANDBOX_PROFILE }]))
    expect(refused(apply(owner, t + 1, [bind('other-js')], entry))).toBe('REGISTRY_NAME_UNLISTED')
    const listed = ok(apply(owner, t + 1, [{ relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'other-js'].sort() }], entry))
    expect(ok(apply(owner, t + 2, [bind('other-js')], listed)).bindings.get('list')).toMatchObject({ interpreter: 'other-js', interpreterRef: other, programHash: hashUnder(other) })
    // On a bound topic the resolved hash decides: the same bind again is a no-op; once the entry
    // rotates, the same fact names another program (AUTHORITY_BIND_EXISTS) and the binding keeps its ref
    const both = ok(apply(owner, t + 2, [bind()], listed))
    expect(ok(apply(owner, t + 3, [bind()], both)).bindings.get('list')).toBe(both.bindings.get('list'))
    const rotated = ok(apply(owner, t + 3, [{ relation: 'registry_entry', at: '/', registry: 'interpreter', name: DEFAULT_INTERPRETER, ref: other, profile: REDUCER_SANDBOX_PROFILE }], both))
    expect(refused(apply(owner, t + 4, [bind()], rotated))).toBe('AUTHORITY_BIND_EXISTS')
    expect(rotated.bindings.get('list')?.interpreterRef).toBe(QUICKJS_INTERPRETER_REF)
    // A bound topic's bind is refused as existing before its interpreter is looked at
    expect(refused(apply(owner, t + 3, [bind('no-such')], both))).toBe('AUTHORITY_BIND_EXISTS')
    // A rebind that only changes the interpreter is a program change: the revision moves
    const from = { programHash: hashUnder(QUICKJS_INTERPRETER_REF), revision: 0 }
    const rebind = (interpreter: string, f = from) => ({ relation: 'rebind' as const, topics: ['list'], module, exportName: 'default', imports: {}, builtins: {}, interpreter, from: f })
    const moved = ok(apply(owner, t + 3, [rebind('other-js')], both))
    expect(moved.bindings.get('list')).toMatchObject({ interpreter: 'other-js', interpreterRef: other, programHash: hashUnder(other), revision: 1 })
    // Under the name it already resolves to, a rebind is a no-op; a stale rebind is refused as stale before its interpreter is looked at
    expect(ok(apply(owner, t + 4, [rebind('other-js', { programHash: 'ab'.repeat(32), revision: 9 })], moved)).bindings.get('list')).toBe(moved.bindings.get('list'))
    expect(refused(apply(owner, t + 4, [rebind('no-such', from)], moved))).toBe('AUTHORITY_REBIND_STALE')
    expect(refused(apply(owner, t + 4, [rebind('no-such', { programHash: hashUnder(other), revision: 1 })], moved))).toBe('REGISTRY_NAME_UNKNOWN')
    // A decoded bind always names its interpreter: a fact without one is malformed
    expect(applyChanged(bind(), t, {})).toBe('ok')
    expect(applyChanged(bind(), t, { interpreter: undefined })).toBe('AUTHORITY_MALFORMED')
  })

  it('a step of the signers says who orders a domain, and those below that follow it: `settings` changes its times and formats, and never who', () => {
    const { genesis, base, apply } = authority(), rules = authorityGenesisOf(genesis)
    const key = () => orderingKeyOf(createLogIdentity()).publicKeyHex, [one, two] = [key(), key()], ordered = (k: string, windowMs = 1000) => finalityBinding(sequencerPolicy(k, { windowMs }))
    let regs = ok(apply(owner, T0 + 900, [
      { relation: 'registry_entry', at: '/', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! },
      { relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'sequencer'].sort() },
    ])), at = T0 + 1000
    const named = (orders: Readonly<Record<string, VerifierBinding>>): string => {
      // By then nobody goes back over the step before any more (`MAX_FORMER`)
      const [ask, say] = stepFacts(genesis.logId, owner, regs.signers.step, orders, at += USUAL_WAIT_MS)
      const asked = applyAuthorityEntry(rules, regs, ask.said, at)
      if (!asked.ok) return asked.code
      const said = applyAuthorityEntry(rules, asked.registers, say.said, at + 1)
      if (!said.ok) return `${said.code}: ${said.reason}`
      regs = said.registers
      return 'ok'
    }
    const last = (domain: string) => regs.domainFinality.get(domain)!.at(-1)!
    const stepOf = (domain: string): number => (last(domain).by as { readonly step: { readonly number: number } }).step.number
    const change = (domain: string, verifier: VerifierBinding) => apply(owner, at += 10, [{ relation: 'settings', topic: domain, order: verifier }], regs)
    expect(base.domainFinality.get('/')!.map(s => s.by)).toEqual([{ step: NO_STEP }])
    expect(refused(change('/', ordered(one)))).toBe('SIGNERS_BY_STEP')
    expect(named({ '/': ordered(one) })).toBe('ok')
    const first = regs.signers.step
    expect(last('/')).toEqual({ from: at + 2, verifier: ordered(one), by: { step: { number: 1, hash: first.hash } }, own: true })
    // `chat` says nothing itself, so it is ordered there too
    expect(last('chat')).toEqual({ from: at + 2, verifier: ordered(one), by: { step: { number: 1, hash: first.hash } } })
    // Its times change by whoever governs, under the same step
    regs = ok(change('/', ordered(one, 2000)))
    expect(last('/')).toEqual({ from: at + 1, verifier: ordered(one, 2000), by: { step: { number: 1, hash: first.hash } }, own: true })
    for (const other of [ordered(two), NOTARY]) expect(refused(change('/', other))).toBe('SIGNERS_BY_STEP')
    // A step that names another domain counts here too
    expect(named({ chat: ordered(two) })).toBe('ok')
    expect(['/', 'chat'].map(domain => [last(domain).from, stepOf(domain)])).toEqual([[at + 2, 2], [at + 2, 2]])
    expect(last('/').verifier).toEqual(ordered(one, 2000))
    // A key that orders one domain may take another; one that was replaced never comes back
    expect(named({ '/': ordered(two) })).toBe('ok')
    expect(named({ '/': ordered(one) })).toMatch('SIGNERS_INVALID')
    expect(named({ '/': ordered(two, 3000) })).toMatch('SIGNERS_INVALID')
    expect(named({ nope: ordered(key()) })).toMatch('SIGNERS_INVALID')
    expect(named({ authority: ordered(key()) })).toMatch('AUTHORITY_MALFORMED')
    expect(named({ '/': ordered(owner.publicKeyHex) })).toMatch('ORDERING_KEY_IN_USE')
    expect(named({ '/': { ...ordered(key()), verifier: 'anchor-quorum' } })).toMatch('DOMAIN_LANE_FINALITY_MISMATCH')
    // A sealed finality stays, and its orderer names the last step as every other does
    regs = ok(apply(owner, at += 10, [seal('chat', 'settings.order')], regs))
    expect(named({ chat: ordered(key()) })).toMatch('sealed')
    const count = regs.signers.step.number
    expect(named({ '/': NOTARY })).toBe('ok')
    expect([stepOf('chat'), stepOf('/'), last('chat').verifier]).toEqual([count + 1, count + 1, ordered(two)])
    expect(named({})).toBe('ok')
    expect([stepOf('chat'), stepOf('/')]).toEqual([count + 2, count + 1])
  })

  it('registry_entry: an admin names a program; a body that it carries hashes to its ref', () => {
    const { apply, applyChanged } = authority()
    const t = T0 + 1_100
    const verifierRef = programRef(utf8('a verifier'))
    const regs = ok(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'wasm-native/v1' }]))
    expect(regs.registry.get('sequence')).toEqual([{ from: t + 1, registry: 'proof', ref: verifierRef, profile: 'wasm-native/v1', made: madeByOwner(regs, t) }])
    expect(refused(apply(writer, t, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'wasm-native/v1' }]))).toBe('AUTHORITY_UNAUTHORIZED')
    // A body that comes along hashes to the ref, and has a limit
    const source = utf8('a program')
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'interpreter', name: 'qjs', ref: verifierRef, profile: 'quickjs', body: source }]))).toBe('PROGRAM_BODY_MISMATCH')
    const huge = new Uint8Array(PROGRAM_INLINE_MAX_BYTES + 1)
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'interpreter', name: 'huge', ref: programRef(huge), profile: 'wasm/v1', body: huge }]))).toBe('PROGRAM_BODY_TOO_LARGE')
    expect(ok(apply(owner, t, [{ relation: 'registry_entry', at: '/', registry: 'interpreter', name: 'mine', ref: programRef(source), profile: 'quickjs', body: source }])).registry.get('mine')![0]!.ref).toBe(programRef(source))
    // A seal on the entry's name, on the authority domain
    const sealed = ok(apply(owner, t, [seal('/', 'registry:sequence')]))
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'wasm-native/v2' }], sealed))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'other', ref: verifierRef, profile: 'wasm-native/v2' }], sealed))).toBe('ok')
    // A seal stands at a place, and the authority is none: one elsewhere leaves the entry at `/` open
    expect(applyChanged(seal('/', 'registry:sequence'), t, {})).toBe('ok')
    expect(applyChanged(seal('/', 'registry:sequence'), t, { at: 'authority' })).toBe('AUTHORITY_MALFORMED')
    const elsewhere = ok(apply(owner, t, [seal('notes', 'registry:sequence')]))
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', at: '/', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'wasm-native/v2' }], elsewhere))).toBe('ok')
    const entry: AuthorityAssertion = { relation: 'registry_entry', at: '/', registry: 'proof', name: 'x', ref: verifierRef, profile: 'p' }
    expect(applyChanged(entry, t, {})).toBe('ok')
    for (const bad of [{ registry: 'ledger' }, { name: 'Bad Name' }, { ref: 'sha256-abc' }, { profile: '' }, { body: 'not bytes' }]) {
      expect(applyChanged(entry, t, bad)).toBe('AUTHORITY_MALFORMED')
    }
  })

  it('a topic bound after genesis is in the domain that its name says: that domain\'s rules and grants decide it', () => {
    const { genesis, apply } = authority()
    const rules = authorityGenesisOf(genesis)
    const t = T0 + 1_200
    const module = programRef(utf8('export default {}'))
    // `chat/board` is in no setting of the genesis: `chat` above it is
    const bound = ok(apply(owner, t, [{ relation: 'bind', topics: ['chat/board'], module, exportName: 'default', imports: {}, builtins: {}, initialState: null }]))
    const can = (regs: AuthorityRegisters, target: string) => capable(rules, regs, writer.publicKeyHex, 'write', target)
    expect([can(bound, 'topic:chat/board'), can(bound, 'topic:list')]).toEqual([true, true])
    // A rule on `chat` holds the page's writer grant back from `chat/board`; the root stays open
    const cut = ok(apply(owner, t + 1, [ruleStatement(onlyHere('chat'))], bound))
    expect([can(cut, 'topic:chat/board'), can(cut, 'topic:list')]).toEqual([false, true])
    // A grant on `chat` reaches `chat/board` below the rule
    const granted = ok(apply(owner, t + 2, [{ relation: 'power', who: deviceSubjectOf(writer.publicKeyHex), may: ['role:writer'], at: 'chat' }], cut))
    expect(can(granted, 'topic:chat/board')).toBe(true)
  })
})

describe('per-domain fact fuel', () => {
  /** Charges 500,000 JS ticks (2,000,000 fuel): over the default budget, under 3,000,000. */
  const HEAVY: DomainProgram = {
    hash: 'f'.repeat(64),
    reduce(state, _command, input, ctx) {
      ctx.meter.charge('jsTicks', 500_000)
      return { state: [...(Array.isArray(state) ? state : []), input] }
    },
  }
  const outcomeWith = async (factFuel: number | undefined): Promise<string | undefined> => {
    const { genesis } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: T0, finality: 'none',
      settings: { '/': { ...(factFuel !== undefined ? { limits: { fuel: factFuel } } : {}) } },
    })
    const session = new LogSession({
      logId: genesis.logId, genesis, identity: owner, programs: [HEAVY],
      initialBindings: [{ topic: 'heavy', programHash: HEAVY.hash, initialState: [] }],
      now: () => T0 + 10,
    })
    const res = await session.authorCommand({ topic: 'heavy', command: 'add', input: 1, authorTimeMs: T0 + 10 })
    return res.provisionalOutcome?.status
  }

  it('folds a fact under its domain\'s declared budget: a bigger budget accepts what the default refuses as fuel exhausted', async () => {
    expect(await outcomeWith(undefined)).toBe('fuel_exhausted')
    expect(await outcomeWith(3_000_000)).toBe('accepted')
    expect(await outcomeWith(1_500_000)).toBe('fuel_exhausted')
  })

  it('goes by what the rules say at the time of each fact, also where they came late: from then on, on every device', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', finality: 'none' })
    let clock = Date.now()
    const device = () => LogSession.open({ logId: genesis.logId, identity: owner, host, genesis, programs: [HEAVY], initialBindings: [{ topic: 'heavy', programHash: HEAVY.hash, initialState: [] }], now: () => clock })
    const a = await device(), b = await device(), outcomes = (s: LogSession) => s.getEngine().listOutcomes().filter(o => o.topic === 'heavy').map(o => o.status)
    const write = async (s: LogSession, input: number) => { clock += 10; await s.authorCommand({ topic: 'heavy', command: 'add', input }) }
    await write(b, 1)
    clock += 10
    expect(await a.submitAuthority([{ relation: 'settings', topic: '/', limits: { fuel: 3_000_000 } }])).toMatchObject({ ok: true })
    expect([a.factFuel('heavy'), b.factFuel('heavy')]).toEqual([3_000_000, 1_000_000])
    // This one doesn't know of the change yet, and folds the fact again once it does
    await write(b, 2)
    expect(outcomes(b)).toEqual(['fuel_exhausted', 'fuel_exhausted'])
    for (const s of [a, b, a]) await s.syncWithHost()
    clock += 10
    expect(await a.submitAuthority([{ relation: 'settings', topic: '/', limits: { fuel: null } }])).toMatchObject({ ok: true })
    await write(a, 3)
    for (const s of [a, b, a]) await s.syncWithHost()
    const cold = await device()
    await cold.syncWithHost()
    for (const s of [a, b, cold]) expect([outcomes(s), s.getEngine().getTopicState('heavy'), s.factFuel('heavy')]).toEqual([['fuel_exhausted', 'accepted', 'fuel_exhausted'], [2], 1_000_000])
  })
})

it('encodes only the visible slice of a binary field, using identical tagged base64 on every platform', () => {
  for (const n of [0, 1, 2, 3, 511, 512, 32768, 65537]) {
    const data = Uint8Array.from({ length:n+9 }, (_,i) => i % 251).subarray(3,n+3)
    const wire = encodeLogWire(data)
    expect(wire).toBe(JSON.stringify({ [n < 512 ? '$b' : '$B']: Buffer.from(data).toString('base64') }))
    expect(decodeLogWire(wire)).toEqual(data)
  }
})
