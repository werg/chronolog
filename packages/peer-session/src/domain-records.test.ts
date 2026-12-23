import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { bytesToHex, NO_STEP, utf8 } from '@chronolog/canonical'
import { STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import { ANYONE, PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF, USUAL_WAIT_MS } from '@chronolog/authority'
import { encodeKernelCbor, signFact, type DomainProgram, type FactPart } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  applyAuthorityFact,
  AuthorityRegisters,
  admitAs,
  bindingProgramHash,
  capable,
  createAuthorityFact,
  deviceSubjectOf,
  domainUsesAt,
  evaluationOf,
  registryAt,
  type AuthorityAssertion,
  type AuthorityApplyResult,
} from './datalog-authority.js'
import { DEFAULT_DOMAIN_PRIVACY, DEFAULT_FACT_FUEL, GENESIS_POSITION, MAX_FACT_FUEL, domainRecordOf, finalityBinding } from './domain-records.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { LogAuthorityView } from './log-authority-view.js'
import { logSignalDomain } from './log-signals.js'
import { authorityGenesisOf, finalityOf, genesisRegistersOf } from './log-session-genesis.js'
import { genesisLogId } from './genesis-parts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogService, LogSession, metadataHiddenAt } from './log-session.js'
import type { DomainLogGenesis, DomainPrivacy, VerifierBinding } from './log-session-types.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { stepFacts, withPasskey } from './ordering-step.fixture.js'
import { PROGRAM_INLINE_MAX_BYTES, programRef } from './program-bodies.js'
import { ANCHOR_QUORUM_PROFILE, DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF, REDUCER_SANDBOX_PROFILE, SEQUENCE_REGISTRY, STANDARD_REGISTRY, STANDARD_USES } from './program-registry.js'
import { sequencerPolicy } from './settled-sequence.js'

/**
 * Domain records and the authority relations that rotate them (docs/SOVEREIGN_DOMAINS.md §1, §5,
 * §6): genesis v2, the five relations (who may state them, seals, shapes, inline bodies), and the
 * registers' segments that `privacyAt`, `finalityAt` and `laneAt` read.
 */

const T0 = 1_000_000
const owner = createLogIdentity()
const writer = createLogIdentity()
const SEALED: DomainPrivacy = { ...DEFAULT_DOMAIN_PRIVACY, authorTime: 'sealed', author: 'pseudonym' }
const NOTARY: VerifierBinding = { verifier: 'anchor-quorum', policy: notaryPolicy(owner.publicKeyHex, { slackMs: 10, intervalMs: 0 }) }

function genesisOf(): DomainLogGenesis {
  return buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner),
    createdAtMs: T0,
    domains: [
      { domain: 'notes', topics: ['list'], isDefaultDomain: true },
      { domain: 'team', topics: ['chat'], privacy: { content: { group: 'ab'.repeat(32) } } },
    ],
  }).genesis
}

/** A log where `writer` holds writer, and a function applying one fact at `t` to given registers. */
function authority() {
  const genesis = genesisOf()
  const rules = authorityGenesisOf(genesis)
  const step = (regs: AuthorityRegisters, fact: ReturnType<typeof createAuthorityFact>, t: number): AuthorityApplyResult =>
    applyAuthorityFact(rules, regs, evaluationOf(rules, regs), fact, t)
  const admitted = step(AuthorityRegisters.initial(rules), createAuthorityFact({
    logId: genesis.logId, author: owner, authorTimeMs: T0, assertions: admitAs(writer.publicKeyHex, 'writer'),
  }), T0)
  if (!admitted.ok) throw new Error(admitted.reason)
  const apply = (by: typeof owner, t: number, assertions: readonly AuthorityAssertion[], regs: AuthorityRegisters = admitted.registers): AuthorityApplyResult =>
    step(regs, createAuthorityFact({ logId: genesis.logId, author: by, authorTimeMs: t, assertions }), t)
  const applyParts = (by: typeof owner, t: number, parts: readonly FactPart[]): AuthorityApplyResult =>
    step(admitted.registers, signFact({ v: 1, author: by.publicKey, authorTime: t, target: { kind: 'log', logId: genesis.logId }, label: 'public', parts }, by.signingSeed), t)
  return { genesis, base: admitted.registers, apply, applyParts }
}

/** The registers after an accepted fact; a refusal fails the assertion with its code. */
const ok = (r: AuthorityApplyResult): AuthorityRegisters => {
  expect(r.ok ? 'ok' : `${r.code}: ${r.reason}`).toBe('ok')
  return (r as Extract<AuthorityApplyResult, { ok: true }>).registers
}
const refused = (r: AuthorityApplyResult): string => (r.ok ? 'ok' : r.code)

// The least authorize hook the pinned profile compiles: no imports, `memory`, `alloc(n) -> 0` and
// `authorize(p, n) -> 1` (allows everything)
const hookWasm = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0,
  1, 12, 2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, // types: (i32) -> i32, (i32, i32) -> i32
  3, 3, 2, 0, 1, // functions
  5, 3, 1, 0, 1, // one memory page
  7, 30, 3, 6, ...utf8('memory'), 2, 0, 5, ...utf8('alloc'), 0, 0, 9, ...utf8('authorize'), 0, 1, // exports
  10, 11, 2, 4, 0, 0x41, 0, 0x0b, 4, 0, 0x41, 1, 0x0b, // code
])
// A rule set that is not standard: the standard one under its own ref (analyzed like any other)
const RULES_SOURCE = `${STANDARD_AUTHORITY_RULES}\n// a custom rule set\n`

describe('genesis', () => {
  it('states domain records, the authority finality and the rule set, and round-trips through its id and the wire', () => {
    const genesis = genesisOf()
    expect(genesis.authorityRules).toBe(STANDARD_AUTHORITY_RULES_REF)
    expect(genesis.roles).toBe(STANDARD_ROLES_REF)
    expect(genesis.grants).toEqual([{ subject: SIGNED_IN, role: 'writer', target: PAGE }])
    expect(genesis.authorityFinality.verifier).toBe('anchor-quorum')
    expect(genesis.domains.map(d => [d.domain, d.isDefaultDomain, d.privacy.content])).toEqual([
      ['notes', true, 'public'],
      ['team', false, { group: 'ab'.repeat(32) }],
    ])
    expect(genesis.domains[0]!.privacy).toEqual(DEFAULT_DOMAIN_PRIVACY)
    expect(genesisLogId(genesis)).toBe(genesis.logId)
    const back = decodeLogWire(encodeLogWire(genesis)) as DomainLogGenesis
    expect(back).toEqual(genesis)
    expect(genesisLogId(back)).toBe(genesis.logId)
    // Any field changes the id: a domain's privacy, its finality, the rule set, the grants
    const sealed = { ...back, domains: [{ ...back.domains[0]!, privacy: SEALED }, back.domains[1]!] }
    expect(genesisLogId(sealed)).not.toBe(genesis.logId)
    expect(genesisLogId({ ...back, authorityRules: programRef(utf8(RULES_SOURCE)) })).not.toBe(genesis.logId)
    expect(genesisLogId({ ...back, grants: [] })).not.toBe(genesis.logId)
  })

  it('states its grants (signed-in writers by default, anyone, or invitation only), and the finality for the authority domain and every domain without its own', () => {
    const notary = notaryPolicy(owner.publicKeyHex)
    const open = [{ subject: ANYONE, role: 'writer', target: PAGE }, { subject: ANYONE, role: 'reader', target: PAGE }]
    const { genesis } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: T0, grants: open, finality: notary,
      domains: [{ domain: 'a', topics: ['x'], isDefaultDomain: true }, { domain: 'b', topics: ['y'], finality: 'none' }],
    })
    expect(genesis.authorityRules).toBe(STANDARD_AUTHORITY_RULES_REF)
    expect(STANDARD_AUTHORITY_RULES_REF).toBe(programRef(utf8(STANDARD_AUTHORITY_RULES)))
    expect(genesis.grants).toEqual(open)
    expect(buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: T0, grants: [] }).genesis.grants).toEqual([])
    // The creator owns the page (its account), and the genesis grants hold from the start
    const initial = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    expect([...initial.grants.values()].map(g => [g.subject, g.role, g.target]).sort()).toEqual([
      [ANYONE, 'reader', PAGE], [ANYONE, 'writer', PAGE], ['acct:owner', 'owner', PAGE],
    ])
    expect(genesis.authorityFinality.policy).toEqual(notary)
    const regs = genesisRegistersOf(genesis)
    expect(finalityOf(regs, 'authority')?.keys).toEqual([owner.publicKeyHex])
    expect(finalityOf(regs, 'a')?.keys).toEqual([owner.publicKeyHex])
    expect(finalityOf(regs, 'b')).toBeNull()
    expect(finalityOf(regs, 'nope')).toBeNull()
  })

  it('refuses a field it does not know, an invalid fact fuel and a malformed privacy, at creation and in the genesis check', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const base = { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'app', topics: ['t'], isDefaultDomain: true }] }
    await expect(createLog(service, { ...base, domains: [{ domain: 'app', topics: ['t'], lane: 'settled-sequence' } as never] })).rejects.toThrow('OPTION_UNKNOWN')
    for (const factFuel of [0, -5, 1.5, MAX_FACT_FUEL + 1]) {
      await expect(createLog(service, { ...base, domains: [{ domain: 'app', topics: ['t'], factFuel }] })).rejects.toThrow('DOMAIN_FACT_FUEL_INVALID')
    }
    await expect(createLog(service, { ...base, domains: [{ domain: 'app', topics: ['t'], privacy: { content: { group: 'team' } } }] })).rejects.toThrow('DOMAIN_PRIVACY_INVALID')
    await expect(createLog(service, { ...base, domains: [{ domain: 'app', topics: ['t'], factFuel: MAX_FACT_FUEL }] })).resolves.toHaveProperty('logId')
    // A genesis built by hand (its id recomputed) is checked again when a service opens it
    const { genesis } = buildLogGenesis({ ...base, createdAtMs: Date.now() })
    const forge = (domain: object): DomainLogGenesis => {
      const body = { ...genesis, seed: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), domains: [{ ...genesis.domains[0]!, ...domain }] }
      return { ...body, logId: genesisLogId(body) }
    }
    await expect(service.openLog({ genesis: forge({ lane: 'settled-sequence' }) })).rejects.toThrow('DOMAIN_RECORD_INVALID')
    await expect(service.openLog({ genesis: forge({ factFuel: MAX_FACT_FUEL + 1 }) })).rejects.toThrow('DOMAIN_FACT_FUEL_INVALID')
    // A verifier the standard registry does not name, or one the domain does not list
    await expect(service.openLog({ genesis: forge({ finality: { verifier: 'bft-qc', policy: 'none' } }) })).rejects.toThrow('REGISTRY_NAME_UNKNOWN')
    await expect(service.openLog({ genesis: forge({ finality: { verifier: 'risc0-sequence', policy: 'none' } }) })).rejects.toThrow('REGISTRY_NAME_UNKNOWN')
    await expect(service.openLog({ genesis: forge({ uses: ['risc0-sequence'] }) })).rejects.toThrow('REGISTRY_NAME_UNLISTED')
    await expect(service.openLog({ genesis: forge({ finality: { verifier: 'Bad Name', policy: 'none' } }) })).rejects.toThrow('DOMAIN_FINALITY_INVALID')
    const unknownRules = { ...genesis, authorityRules: programRef(utf8(RULES_SOURCE)) }
    await expect(service.openLog({ genesis: { ...unknownRules, logId: genesisLogId(unknownRules) } })).rejects.toThrow('AUTHORITY_RULES_UNKNOWN')
    await expect(service.openLog({ genesis: forge({}) })).resolves.toHaveProperty('logId')
  })

  it('names the domain its signals go by, one of its own, and a hand-built genesis that names none is refused', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const domains = [{ domain: 'a', topics: ['x'] }, { domain: 'b', topics: ['y'], isDefaultDomain: true }, { domain: 'c', topics: ['z'], privacy: { content: { group: 'a'.repeat(64) } } }]
    const made = (signals?: string) => buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: 1000, domains, ...(signals !== undefined ? { signals } : {}) }).genesis
    expect(made().signals).toBe('b')
    expect(logSignalDomain(made('c'))).toMatchObject({ domain: 'c' })
    for (const signals of ['nope', 'authority', '']) expect(() => made(signals)).toThrow('GENESIS_SIGNALS_INVALID')
    const body = { ...made(), signals: 'nope' }, genesis = { ...body, logId: genesisLogId(body) }
    await expect(service.openLog({ genesis })).rejects.toThrow('GENESIS_SIGNALS_INVALID')
    expect(() => new LogSession({ logId: genesis.logId, genesis, identity: owner, domains: genesis.domains })).toThrow('GENESIS_INVALID')
  })

  it('has exactly one domain marked default, at creation and when a service opens a hand-built genesis', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const two = [{ domain: 'a', topics: ['x'], isDefaultDomain: true }, { domain: 'b', topics: ['y'], isDefaultDomain: true }]
    await expect(createLog(service, { creator: owner, creatorAccountId: 'owner', domains: two })).rejects.toThrow('DOMAIN_RECORD_INVALID: domains a and b are both marked default')
    expect(() => buildLogGenesis({ creator: owner, creatorAccountId: 'owner', domains: two, createdAtMs: Date.now() })).toThrow('DOMAIN_RECORD_INVALID')
    const { genesis } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', domains: [two[0]!, { ...two[1]!, isDefaultDomain: false }], createdAtMs: Date.now() })
    const body = { ...genesis, domains: genesis.domains.map(d => ({ ...d, isDefaultDomain: true })) }
    await expect(service.openLog({ genesis: { ...body, logId: genesisLogId(body) } })).rejects.toThrow('both marked default')
    await expect(service.openLog({ genesis })).resolves.toHaveProperty('logId')
    const none = { ...genesis, domains: genesis.domains.map(d => ({ ...d, isDefaultDomain: false })) }
    const unmarked = { ...none, logId: genesisLogId(none) }
    await expect(service.openLog({ genesis: unmarked })).rejects.toThrow('one of a log\'s domains is marked default')
    expect(() => new LogSession({ logId: unmarked.logId, genesis: unmarked, identity: owner, domains: unmarked.domains })).toThrow('GENESIS_INVALID')
    expect(() => buildLogGenesis({ creator: owner, domains: two.map(({ domain, topics }) => ({ domain, topics })) })).toThrow('one of a log\'s domains is marked default')
    // An only one needs no mark
    expect(buildLogGenesis({ creator: owner, domains: [{ domain: 'a', topics: ['x'] }] }).genesis.domains[0]!.isDefaultDomain).toBe(true)
  })
})

describe('domain relations', () => {
  it('seeds each register at the genesis position', () => {
    // A domain that names no list uses every standard name
    expect(domainRecordOf({ domain: 'plain', topics: ['t'] }).uses).toEqual(STANDARD_USES)
    const { base, genesis } = authority()
    expect(base.domainPrivacy.get('team')).toEqual([{ from: GENESIS_POSITION, privacy: genesis.domains[1]!.privacy }])
    expect(base.domainFinality.get('authority')).toEqual([{ from: GENESIS_POSITION, verifier: genesis.authorityFinality, step: NO_STEP }])
    expect(base.authorityRules).toEqual([{ from: GENESIS_POSITION, rules: STANDARD_AUTHORITY_RULES_REF }])
    // The standard registry entries, and every domain's list of the names it uses (default: all of them)
    expect([...base.registry]).toEqual([...STANDARD_REGISTRY].map(([name, entry]) => [name, [{ from: GENESIS_POSITION, ...entry }]]))
    for (const d of ['authority', 'notes', 'team']) expect(base.domainUses.get(d)).toEqual([{ from: GENESIS_POSITION, uses: STANDARD_USES }])
    // The new registers survive a store's record round trip
    const back = AuthorityRegisters.fromRecord(decodeLogWire(encodeLogWire(base.toRecord())) as ReturnType<AuthorityRegisters['toRecord']>)
    expect(back.toRecord()).toEqual(base.toRecord())
  })

  it('domain_privacy: an admin rotates it from the next author time; a writer, a sealed domain, an unknown domain and a malformed record are refused', () => {
    const { apply, applyParts } = authority()
    const t = T0 + 500
    const regs = ok(apply(owner, t, [{ relation: 'domain_privacy', domain: 'notes', privacy: SEALED }]))
    expect(regs.domainPrivacy.get('notes')).toEqual([{ from: GENESIS_POSITION, privacy: DEFAULT_DOMAIN_PRIVACY }, { from: t + 1, privacy: SEALED }])
    expect(refused(apply(writer, t, [{ relation: 'domain_privacy', domain: 'notes', privacy: SEALED }]))).toBe('AUTHORITY_UNAUTHORIZED')
    const sealed = ok(apply(owner, t, [{ relation: 'seal', action: 'privacy', resource: 'notes' }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_privacy', domain: 'notes', privacy: SEALED }], sealed))).toBe('AUTHORITY_SEALED')
    // The seal is the domain's: another domain stays open
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_privacy', domain: 'team', privacy: { ...SEALED, content: { group: 'ab'.repeat(32) } } }], sealed))).toBe('ok')
    expect(refused(apply(owner, t, [{ relation: 'domain_privacy', domain: 'nope', privacy: SEALED }]))).toBe('AUTHORITY_UNKNOWN_DOMAIN')
    expect(refused(apply(owner, t, [{ relation: 'domain_privacy', domain: 'authority', privacy: SEALED }]))).toBe('AUTHORITY_MALFORMED')
    const hex = (v: unknown): string => bytesToHex(encodeKernelCbor(v))
    for (const bad of [{ ...SEALED, authorTime: 'hidden' }, { ...SEALED, extra: 1 }, { ...SEALED, content: { group: 'team' } }, { ...SEALED, disclosure: { exports: 'all' } }]) {
      expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'domain_privacy', tuple: ['notes', hex(bad)] }]))).toBe('AUTHORITY_MALFORMED')
    }
  })

  it('domain_finality: an admin rotates the verifier binding; a writer, a seal and a malformed policy are refused', () => {
    const { apply, applyParts, genesis } = authority()
    const t = T0 + 700
    const regs = ok(apply(owner, t, [{ relation: 'domain_finality', domain: 'notes', verifier: NOTARY }]))
    expect(regs.domainFinality.get('notes')!.at(-1)).toEqual({ from: t + 1, verifier: NOTARY, step: { ...NO_STEP } })
    expect(finalityOf(regs, 'notes', t)?.keys).toEqual([])
    expect(finalityOf(regs, 'notes', t + 1)?.keys).toEqual([owner.publicKeyHex])
    // The authority domain's own finality rotates the same way
    expect(ok(apply(owner, t, [{ relation: 'domain_finality', domain: 'authority', verifier: NOTARY }])).domainFinality.get('authority')!.length).toBe(2)
    expect(refused(apply(writer, t, [{ relation: 'domain_finality', domain: 'notes', verifier: NOTARY }]))).toBe('AUTHORITY_UNAUTHORIZED')
    const sealed = ok(apply(owner, t, [{ relation: 'seal', action: 'finality', resource: 'notes' }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_finality', domain: 'notes', verifier: NOTARY }], sealed))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t, [{ relation: 'domain_finality', domain: 'nope', verifier: NOTARY }]))).toBe('AUTHORITY_UNKNOWN_DOMAIN')
    const hex = (v: unknown): string => bytesToHex(encodeKernelCbor(v))
    // A name the registry lacks is refused when applied, a malformed binding when decoded
    expect(refused(apply(owner, t, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'bft-qc', policy: 'none' } }]))).toBe('REGISTRY_NAME_UNKNOWN')
    for (const bad of [
      { verifier: 'Bft QC', policy: 'none' },
      { verifier: 'anchor-quorum', policy: { signers: {} } },
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['writer'] } } },
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['owner'] }, quorum: 0 } },
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['owner'] }, extra: true } },
      { verifier: 'anchor-quorum', policy: 'none', extra: true },
      // Tolerated equivocators are a non-negative integer (settlementPolicyProblem)
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['owner'] }, equivocators: -1 } },
      { verifier: 'anchor-quorum', policy: { signers: { roles: ['owner'] }, equivocators: 1.5 } },
    ]) {
      expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'domain_finality', tuple: ['notes', hex(bad)] }]))).toBe('AUTHORITY_MALFORMED')
    }
    expect(genesis.domains[0]!.finality.verifier).toBe('anchor-quorum')
    // A committee binding declares its tolerated equivocators (floor((4 - 1) / 3) = 1 of four) and is accepted
    const committee = { verifier: 'anchor-quorum', policy: committeePolicy([owner, writer, createLogIdentity(), createLogIdentity()].map(k => k.publicKeyHex), 'majority') } as const
    const bound = ok(apply(owner, t, [{ relation: 'domain_finality', domain: 'notes', verifier: committee }]))
    expect((bound.domainFinality.get('notes')!.at(-1)!.verifier.policy as { equivocators?: number }).equivocators).toBe(1)
  })

  it('registries: a binding names a finality entry the domain lists, resolved where it starts; a rotation keeps the old ref for the old position; seals freeze both', () => {
    const { apply } = authority()
    const t = T0 + 800
    const other = programRef(utf8('another build of the anchor-quorum verifier'))
    const rotated = programRef(utf8('a third build'))
    // A new finality entry; a name of another kind, or none at all, is no verifier
    const regs = ok(apply(owner, t, [{ relation: 'registry_entry', registry: 'finality', name: 'aq-2', ref: other, profile: ANCHOR_QUORUM_PROFILE }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'risc0-sequence', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNKNOWN')
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'no-such', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNKNOWN')
    // An entry keeps its kind
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', registry: 'proof', name: 'aq-2', ref: other, profile: 'x' }], regs))).toBe('AUTHORITY_MALFORMED')
    // A domain lists every standard name until it lists its own: a new entry is unlisted
    expect(domainUsesAt(regs, 'notes', t + 1)).toEqual(STANDARD_USES)
    expect(refused(apply(owner, t + 1, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-2', policy: 'none' } }], regs))).toBe('REGISTRY_NAME_UNLISTED')
    // Once the domain lists its names, a binding names only a listed one
    const listed = ok(apply(owner, t + 1, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'risc0-sequence'] }], regs))
    expect(domainUsesAt(listed, 'notes', t + 2)).toEqual(['anchor-quorum', 'risc0-sequence'])
    expect(domainUsesAt(listed, 'notes', t + 1)).toEqual(STANDARD_USES)
    expect(refused(apply(owner, t + 2, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-2', policy: 'none' } }], listed))).toBe('REGISTRY_NAME_UNLISTED')
    // A list must name entries that exist, and keep the verifier in force
    expect(refused(apply(owner, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'no-such'] }], listed))).toBe('REGISTRY_NAME_UNKNOWN')
    // One encoding per set: names ascending and distinct
    expect(refused(apply(owner, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['risc0-sequence', 'anchor-quorum'] }], listed))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'anchor-quorum'] }], listed))).toBe('AUTHORITY_MALFORMED')
    expect(refused(apply(owner, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['aq-2'] }], listed))).toBe('REGISTRY_NAME_UNLISTED')
    expect(refused(apply(writer, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'aq-2'] }], listed))).toBe('AUTHORITY_UNAUTHORIZED')
    const both = ok(apply(owner, t + 2, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'aq-2'] }], listed))
    const bound = ok(apply(owner, t + 3, [{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-2', policy: 'none' } }], both))
    expect(bound.domainFinality.get('notes')!.at(-1)).toEqual({ from: t + 4, verifier: { verifier: 'aq-2', policy: 'none' }, step: { ...NO_STEP } })
    // Rotating the entry leaves the ref that held at every earlier position
    const later = ok(apply(owner, t + 10, [{ relation: 'registry_entry', registry: 'finality', name: 'aq-2', ref: rotated, profile: ANCHOR_QUORUM_PROFILE }], bound))
    expect(registryAt(later, 'aq-2', t + 4)?.ref).toBe(other)
    expect(registryAt(later, 'aq-2', t + 11)?.ref).toBe(rotated)
    // The standard entries hold from the genesis until a log rotates one
    expect(registryAt(later, 'anchor-quorum', t)?.ref).toBe(STANDARD_REGISTRY.get('anchor-quorum')!.ref)
    // Seals: a sealed entry never rotates, a sealed list never changes (and nothing lifts a seal)
    const sealed = ok(apply(owner, t + 11, [{ relation: 'seal', action: 'registry:aq-2', resource: 'authority' }, { relation: 'seal', action: 'uses', resource: 'notes' }], later))
    expect(refused(apply(owner, t + 12, [{ relation: 'registry_entry', registry: 'finality', name: 'aq-2', ref: other, profile: ANCHOR_QUORUM_PROFILE }], sealed))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t + 12, [{ relation: 'domain_uses', domain: 'notes', uses: ['anchor-quorum', 'aq-2', 'risc0-sequence'] }], sealed))).toBe('AUTHORITY_SEALED')
    // The nearest accepted change: an unsealed entry still rotates
    ok(apply(owner, t + 12, [{ relation: 'registry_entry', registry: 'proof', name: 'risc0-sequence', ref: other, profile: 'risc0/v1' }], sealed))
  })

  it('no program is ever bound in the authority domain, whatever its topic is called, not even once an interpreter is listed there', () => {
    const { apply } = authority()
    const t = T0 + 840, module = programRef(utf8('export default {}'))
    const program = { module, exportName: 'default', imports: {}, builtins: {}, initialState: null }
    const bind = (topic: string, domain = 'authority') => ({ relation: 'bind' as const, topics: [topic], domain, ...program })
    for (const topic of ['list', 'steps']) expect(refused(apply(owner, t, [bind(topic)]))).toBe('AUTHORITY_MALFORMED')
    const uses = apply(owner, t, [{ relation: 'domain_uses', domain: 'authority', uses: [...STANDARD_USES].sort() }])
    if (uses.ok) expect(refused(apply(owner, t + 1, [bind('steps')], uses.registers))).toBe('AUTHORITY_MALFORMED')
    // A rebind can't bring a topic there either: it names no domain, and one that isn't bound is refused
    const from = { programHash: 'ab'.repeat(32), revision: 0 }
    expect(refused(apply(owner, t, [{ relation: 'rebind', topics: ['steps'], module, exportName: 'default', imports: {}, builtins: {}, from }]))).toBe('AUTHORITY_REBIND_UNBOUND')
    expect(refused(apply(owner, t, [bind('steps', 'notes')]))).toBe('ok')
  })

  it('interpreters: a binding runs under a listed interpreter entry, pinned to its ref where the binding lands; the resolved ref is part of the program hash', () => {
    const { apply, applyParts } = authority()
    const t = T0 + 850
    const module = programRef(utf8('export default {}'))
    const other = programRef(utf8('another reducer runtime build'))
    const bind = (interpreter?: string) => ({ relation: 'bind' as const, topics: ['list'], domain: 'notes', module, exportName: 'default', imports: {}, builtins: {}, initialState: null,
      ...(interpreter !== undefined ? { interpreter } : {}) })
    const hashUnder = (interpreterRef: string) => bindingProgramHash({ module, exportName: 'default', imports: {}, builtins: {}, interpreterRef })
    // The default interpreter is the standard QuickJS entry
    const bound = ok(apply(owner, t, [bind()]))
    expect(bound.bindings.get('list')).toMatchObject({ interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, programHash: hashUnder(QUICKJS_INTERPRETER_REF), revision: 0 })
    // A name that is no entry, or an entry of another kind, is no interpreter; a new entry is unlisted until the domain lists it
    expect(refused(apply(owner, t, [bind('no-such')]))).toBe('REGISTRY_NAME_UNKNOWN')
    expect(refused(apply(owner, t, [bind('anchor-quorum')]))).toBe('REGISTRY_NAME_UNKNOWN')
    const entry = ok(apply(owner, t, [{ relation: 'registry_entry', registry: 'interpreter', name: 'other-js', ref: other, profile: REDUCER_SANDBOX_PROFILE }]))
    expect(refused(apply(owner, t + 1, [bind('other-js')], entry))).toBe('REGISTRY_NAME_UNLISTED')
    const listed = ok(apply(owner, t + 1, [{ relation: 'domain_uses', domain: 'notes', uses: [...STANDARD_USES, 'other-js'].sort() }], entry))
    expect(ok(apply(owner, t + 2, [bind('other-js')], listed)).bindings.get('list')).toMatchObject({ interpreter: 'other-js', interpreterRef: other, programHash: hashUnder(other) })
    // On a bound topic the resolved hash decides: the same bind again is a no-op; once the entry
    // rotates, the same fact names another program (AUTHORITY_BIND_EXISTS) and the binding keeps its ref
    const both = ok(apply(owner, t + 2, [bind()], listed))
    expect(ok(apply(owner, t + 3, [bind()], both)).bindings.get('list')).toBe(both.bindings.get('list'))
    const rotated = ok(apply(owner, t + 3, [{ relation: 'registry_entry', registry: 'interpreter', name: DEFAULT_INTERPRETER, ref: other, profile: REDUCER_SANDBOX_PROFILE }], both))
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
    const rest = (r: object) => bytesToHex(encodeKernelCbor({ imports: {}, builtins: {}, initialState: null, ...r }))
    expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'bind', tuple: [['list'], 'notes', module, 'default', rest({})] }]))).toBe('AUTHORITY_MALFORMED')
    expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'bind', tuple: [['list'], 'notes', module, 'default', rest({ interpreter: DEFAULT_INTERPRETER })] }]))).toBe('ok')
  })

  it('seals only accumulate: the fold adds them and nothing removes one', () => {
    const source = readFileSync(resolve(import.meta.dirname, 'datalog-authority.ts'), 'utf8')
    expect(source.match(/\.seals\.(delete|clear)\(/gu)).toBeNull()
    expect(source).toContain('next.seals.add(')
  })

  it('a step of the signers says who orders a domain: domain_finality changes its rules and nothing else of it', () => {
    const { genesis, base, apply } = authority(), rules = authorityGenesisOf(genesis)
    const key = () => orderingKeyOf(createLogIdentity()).publicKeyHex, [one, two] = [key(), key()], ordered = (k: string, windowMs = 1000) => finalityBinding(sequencerPolicy(k, { windowMs }))
    let regs = ok(apply(owner, T0 + 900, [
      { relation: 'registry_entry', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! },
      ...['notes', 'team'].map(domain => ({ relation: 'domain_uses' as const, domain, uses: [...STANDARD_USES, 'sequencer'].sort() })),
    ])), at = T0 + 1000
    const named = (orders: Readonly<Record<string, VerifierBinding>>): string => {
      // By then nobody goes back over the step before any more (`MAX_FORMER`)
      const [ask, say] = stepFacts(genesis.logId, owner, regs.signers.step, orders, at += USUAL_WAIT_MS)
      const asked = applyAuthorityFact(rules, regs, evaluationOf(rules, regs), ask, at)
      if (!asked.ok) return asked.code
      const said = applyAuthorityFact(rules, asked.registers, evaluationOf(rules, asked.registers), say, at + 1)
      if (!said.ok) return `${said.code}: ${said.reason}`
      regs = said.registers
      return 'ok'
    }
    const last = (domain: string) => regs.domainFinality.get(domain)!.at(-1)!
    const change = (domain: string, verifier: VerifierBinding) => apply(owner, at += 10, [{ relation: 'domain_finality', domain, verifier }], regs)
    expect(base.domainFinality.get('notes')!.map(s => s.step)).toEqual([NO_STEP])
    expect(refused(change('notes', ordered(one)))).toBe('SIGNERS_BY_STEP')
    expect(named({ notes: ordered(one) })).toBe('ok')
    const first = regs.signers.step
    expect(last('notes')).toEqual({ from: at + 2, verifier: ordered(one), step: { number: 1, hash: first.hash } })
    // Its times change by whoever governs, under the same step
    regs = ok(change('notes', ordered(one, 2000)))
    expect(last('notes')).toEqual({ from: at + 1, verifier: ordered(one, 2000), step: { number: 1, hash: first.hash } })
    for (const other of [ordered(two), NOTARY]) expect(refused(change('notes', other))).toBe('SIGNERS_BY_STEP')
    // A step that names another domain counts here too
    expect(named({ team: ordered(two) })).toBe('ok')
    expect([last('notes'), last('team')].map(s => [s.from, s.step.number])).toEqual([[at + 2, 2], [at + 2, 2]])
    expect(last('notes').verifier).toEqual(ordered(one, 2000))
    // A key that orders one domain may take another; one that was replaced never comes back
    expect(named({ notes: ordered(two) })).toBe('ok')
    expect(named({ notes: ordered(one) })).toMatch('SIGNERS_INVALID')
    expect(named({ notes: ordered(two, 3000) })).toMatch('SIGNERS_INVALID')
    expect(named({ nope: ordered(key()) })).toMatch('SIGNERS_INVALID')
    expect(named({ authority: ordered(key()) })).toMatch('AUTHORITY_MALFORMED')
    expect(named({ notes: ordered(owner.publicKeyHex) })).toMatch('ORDERING_KEY_IN_USE')
    expect(named({ notes: { ...ordered(key()), verifier: 'anchor-quorum' } })).toMatch('DOMAIN_LANE_FINALITY_MISMATCH')
    // A sealed finality stays, and its orderer names the last step as every other does
    regs = ok(apply(owner, at += 10, [{ relation: 'seal', action: 'finality', resource: 'notes' }], regs))
    expect(named({ notes: ordered(key()) })).toMatch('sealed')
    const count = regs.signers.step.number
    expect(named({ team: NOTARY })).toBe('ok')
    expect([last('notes').step.number, last('team').step.number, last('notes').verifier]).toEqual([count + 1, count + 1, ordered(two)])
    expect(named({})).toBe('ok')
    expect([last('notes').step.number, last('team').step.number]).toEqual([count + 2, count + 1])
  })

  it('registry_entry: an admin names a program; rules and hooks carry a body that hashes to their ref', () => {
    const { apply, applyParts } = authority()
    const t = T0 + 1_100
    const verifierRef = programRef(utf8('a verifier'))
    const regs = ok(apply(owner, t, [{ relation: 'registry_entry', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'risc0/v1' }]))
    expect(regs.registry.get('sequence')).toEqual([{ from: t + 1, registry: 'proof', ref: verifierRef, profile: 'risc0/v1' }])
    expect(refused(apply(writer, t, [{ relation: 'registry_entry', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'risc0/v1' }]))).toBe('AUTHORITY_UNAUTHORIZED')
    // Rules and hooks are evaluated by the authority fold: their bodies travel inline
    const source = utf8(RULES_SOURCE)
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'rules', name: 'mine', ref: programRef(source), profile: 'datalog/v1' }]))).toBe('PROGRAM_BODY_NOT_INLINE')
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'hook', name: 'gate', ref: programRef(hookWasm), profile: 'wasm/v1' }]))).toBe('PROGRAM_BODY_NOT_INLINE')
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'rules', name: 'mine', ref: programRef(source), profile: 'datalog/v1', body: utf8(`${RULES_SOURCE} `) }]))).toBe('PROGRAM_BODY_MISMATCH')
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'interpreter', name: 'qjs', ref: verifierRef, profile: 'quickjs', body: hookWasm }]))).toBe('PROGRAM_BODY_MISMATCH')
    const big = new Uint8Array(64 * 1024 + 1)
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'rules', name: 'big', ref: programRef(big), profile: 'datalog/v1', body: big }]))).toBe('PROGRAM_BODY_TOO_LARGE')
    const huge = new Uint8Array(PROGRAM_INLINE_MAX_BYTES + 1)
    expect(refused(apply(owner, t, [{ relation: 'registry_entry', registry: 'hook', name: 'huge', ref: programRef(huge), profile: 'wasm/v1', body: huge }]))).toBe('PROGRAM_BODY_TOO_LARGE')
    expect(ok(apply(owner, t, [{ relation: 'registry_entry', registry: 'rules', name: 'mine', ref: programRef(source), profile: 'datalog/v1', body: source }])).registry.get('mine')![0]!.ref).toBe(programRef(source))
    // A seal on the entry's name, on the authority domain
    const sealed = ok(apply(owner, t, [{ relation: 'seal', action: 'registry:sequence', resource: 'authority' }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', registry: 'proof', name: 'sequence', ref: verifierRef, profile: 'risc0/v2' }], sealed))).toBe('AUTHORITY_SEALED')
    expect(refused(apply(owner, t + 1, [{ relation: 'registry_entry', registry: 'proof', name: 'other', ref: verifierRef, profile: 'risc0/v2' }], sealed))).toBe('ok')
    expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'seal', tuple: ['registry:sequence', 'notes'] }]))).toBe('AUTHORITY_MALFORMED')
    for (const tuple of [
      ['ledger', 'x', verifierRef, 'p'],
      ['proof', 'Bad Name', verifierRef, 'p'],
      ['proof', 'x', 'sha256-abc', 'p'],
      ['proof', 'x', verifierRef, ''],
      ['proof', 'x', verifierRef, 'p', 'not bytes'],
    ]) {
      expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'registry_entry', tuple }]))).toBe('AUTHORITY_MALFORMED')
    }
  })

  it('authority_rules: a rule set that is not standard carries its source, hooks their wasm, each hashing to its ref', () => {
    const { apply, applyParts } = authority()
    const t = T0 + 1_300
    const ref = programRef(utf8(RULES_SOURCE))
    const hook = { ref: programRef(hookWasm), wasm: hookWasm }
    const regs = ok(apply(owner, t, [{ relation: 'authority_rules', rules: ref, source: RULES_SOURCE, hooks: { authorize: hook } }]))
    expect(regs.authorityRules).toEqual([{ from: GENESIS_POSITION, rules: STANDARD_AUTHORITY_RULES_REF }, { from: t + 1, rules: ref, source: RULES_SOURCE, hooks: { authorize: hook } }])
    // A standard rule set needs no source: every replica holds it
    expect(ok(apply(owner, t, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF }])).authorityRules.at(-1)).toEqual({ from: t + 1, rules: STANDARD_AUTHORITY_RULES_REF })
    // A malformed set is refused, and so is one under which no one would govern
    const broken = 'relation subject_cap(S, C, T, U) derived ingress;\nsubject_cap(S, C, T, U) :- nothing(S, C, T, U).\n'
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: programRef(utf8(broken)), source: broken }]))).toBe('AUTHORITY_MALFORMED')
    const nobody = `relation grant(Subject, Role, Target, Until) base;
relation group_member(Group, Member, Until) base;
relation subject_cap(Subject, Cap, Target, Until) derived ingress;
relation group_closure(Member, Group, Until) derived ingress;
subject_cap(Subject, "read", Target, Until) :- grant(Subject, _, Target, Until).
group_closure(Member, Group, Until) :- group_member(Group, Member, Until).
`
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: programRef(utf8(nobody)), source: nobody }]))).toBe('AUTHORITY_UNGOVERNABLE')
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: ref }]))).toBe('PROGRAM_BODY_NOT_INLINE')
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: ref, source: `${RULES_SOURCE}x` }]))).toBe('PROGRAM_BODY_MISMATCH')
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF, hooks: { post: { ref: hook.ref, wasm: new Uint8Array([1]) } } }]))).toBe('PROGRAM_BODY_MISMATCH')
    const tooBig = 'y'.repeat(64 * 1024 + 1)
    expect(refused(apply(owner, t, [{ relation: 'authority_rules', rules: programRef(utf8(tooBig)), source: tooBig }]))).toBe('PROGRAM_BODY_TOO_LARGE')
    expect(refused(apply(writer, t, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF }]))).toBe('AUTHORITY_UNAUTHORIZED')
    const sealed = ok(apply(owner, t, [{ relation: 'seal', action: 'authority_rules', resource: 'authority' }]))
    expect(refused(apply(owner, t + 1, [{ relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF }], sealed))).toBe('AUTHORITY_SEALED')
    const hex = (v: unknown): string => bytesToHex(encodeKernelCbor(v))
    for (const tuple of [
      ['not a ref'],
      [ref, hex({})],
      [ref, hex({ source: 7 })],
      [ref, hex({ hooks: { authorize: [hook.ref] } })],
      [ref, hex({ hooks: { other: [hook.ref, hookWasm] } })],
      [ref, hex({ source: RULES_SOURCE, extra: 1 })],
    ]) {
      expect(refused(applyParts(owner, t, [{ kind: 'assertion', relation: 'authority_rules', tuple }]))).toBe('AUTHORITY_MALFORMED')
    }
  })

  it('a topic bound after genesis is under the domain its binding names: that domain\'s cut and grants decide it', () => {
    const { genesis, apply } = authority()
    const rules = authorityGenesisOf(genesis)
    const t = T0 + 1_200
    const module = programRef(utf8('export default {}'))
    // `board` is in no genesis record: its binding puts it in `team`, not the default domain
    const bound = ok(apply(owner, t, [{ relation: 'bind', topics: ['board'], domain: 'team', module, exportName: 'default', imports: {}, builtins: {}, initialState: null }]))
    const can = (regs: AuthorityRegisters, target: string) => capable(rules, regs, writer.publicKeyHex, 'write', target)
    expect([can(bound, 'topic:board'), can(bound, 'topic:list')]).toEqual([true, true])
    // A cut on `team` holds the page's writer grant back from `board`; the default domain stays open
    const cut = ok(apply(owner, t + 1, [{ relation: 'target_policy', target: 'domain:team', inherit: false }], bound))
    expect([can(cut, 'topic:board'), can(cut, 'topic:list')]).toEqual([false, true])
    // A grant on `team` reaches `board` below the cut
    const granted = ok(apply(owner, t + 2, [{ relation: 'grant', subject: deviceSubjectOf(writer.publicKeyHex), role: 'writer', target: 'domain:team' }], cut))
    expect(can(granted, 'topic:board')).toBe(true)
  })
})

describe('registers at a cut', () => {
  it('privacyAt, finalityAt and laneAt switch at the fact after the rotation, and the view keeps inline bodies', () => {
    const genesis = genesisOf()
    const view = new LogAuthorityView(genesis)
    const r = T0 + 2_000
    const source = utf8(RULES_SOURCE)
    view.ingest([createAuthorityFact({
      logId: genesis.logId, author: owner, authorTimeMs: r,
      assertions: [
        { relation: 'domain_privacy', domain: 'notes', privacy: SEALED },
        { relation: 'domain_finality', domain: 'notes', verifier: NOTARY },
        { relation: 'registry_entry', registry: 'rules', name: 'mine', ref: programRef(source), profile: 'datalog/v1', body: source },
      ],
    })])
    expect(view.privacyAt('notes', r)).toEqual(DEFAULT_DOMAIN_PRIVACY)
    expect(view.privacyAt('notes', r + 1)).toEqual(SEALED)
    expect(view.privacyAt('notes', 0)).toEqual(DEFAULT_DOMAIN_PRIVACY)
    expect(view.finalityAt('notes', r)).toEqual(genesis.domains[0]!.finality)
    expect(view.finalityAt('notes', r + 1)).toEqual(NOTARY)
    expect(view.laneAt('notes', r + 1)).toBe('authored-order')
    expect(view.privacyAt('team', r + 1)).toEqual(genesis.domains[1]!.privacy)
    expect(view.privacyAt('nope', r)).toBeUndefined()
    expect(metadataHiddenAt(view, 'notes', r)).toBe(false)
    expect(metadataHiddenAt(view, 'notes', r + 1)).toBe(true)
    expect(view.programs.held(programRef(source))).toEqual(source)
    // A writer's rotation is refused, so the register keeps the owner's
    view.ingest([createAuthorityFact({ logId: genesis.logId, author: writer, authorTimeMs: r + 10, assertions: [{ relation: 'domain_privacy', domain: 'notes', privacy: DEFAULT_DOMAIN_PRIVACY }] })])
    expect(view.privacyAt('notes', r + 11)).toEqual(SEALED)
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
      domains: [{ domain: 'app', topics: ['heavy'], isDefaultDomain: true, ...(factFuel !== undefined ? { factFuel } : {}) }],
    })
    const session = new LogSession({
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [HEAVY],
      initialBindings: [{ domain: 'app', topic: 'heavy', programHash: HEAVY.hash, initialState: [] }],
      now: () => T0 + 10,
    })
    const res = await session.authorCommand({ domain: 'app', topic: 'heavy', command: 'add', input: 1, authorTimeMs: T0 + 10 })
    return res.provisionalOutcome?.status
  }

  it('folds a fact under its domain\'s declared budget: a bigger budget accepts what the default refuses as fuel exhausted', async () => {
    expect(DEFAULT_FACT_FUEL).toBe(1_000_000)
    expect(await outcomeWith(undefined)).toBe('fuel_exhausted')
    expect(await outcomeWith(3_000_000)).toBe('accepted')
    expect(await outcomeWith(1_500_000)).toBe('fuel_exhausted')
  })

  /**
   * `(func (export "spin") (param $n i32) (result i32) (local $i i32)
   *    loop local.get $i i32.const 1 i32.add local.tee $i local.get $n i32.lt_s br_if 0 end local.get $i)`
   */
  const SPIN_WASM = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
    0x0a, 0x17, 0x01, 0x15, 0x01, 0x01, 0x7f, 0x03, 0x40, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x48, 0x0d, 0x00, 0x0b, 0x20, 0x01, 0x0b,
  ])
  const SPIN_SOURCE = `import { invoke } from 'chronolog:wasm';
export default { reduce(state, tx) { return { ok: true, state: invoke(tx.payload.ref, 'spin', [tx.payload.n]) } } };`

  /** A wasm call of `n` loop rounds folded on a writer (warm) and on a device replaying from an empty store (cold). */
  const wasmFact = async (factFuel: number | undefined, n: number) => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'owner', finality: 'none',
      domains: [{ domain: 'app', topics: ['spin'], isDefaultDomain: true, ...(factFuel !== undefined ? { factFuel } : {}) }],
    })
    const device = async () => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const session = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
      await session.bootFromHost()
      return { session, cas }
    }
    const warm = await device()
    const ref = `cas:sha256-${await warm.cas.put(SPIN_WASM, [], 'public')}`
    const module = `cas:sha256-${await warm.cas.put(utf8(SPIN_SOURCE), [], 'public')}`
    expect((await warm.session.bindTopic({ domain: 'app', topic: 'spin', module, initialState: 0 })).ok).toBe(true)
    const authored = await warm.session.authorCommand({ domain: 'app', topic: 'spin', command: 'spin', input: { ref, n } })
    await warm.session.syncWithHost()
    const cold = await device()
    await cold.session.syncWithHost()
    const outcomes = (s: LogSession) => s.getEngine('app').listOutcomes().filter(o => o.topic === 'spin').map(o => ({ status: o.status, usage: o.usage, totalFuel: o.totalFuel }))
    return { provisional: authored.provisionalOutcome, warm: outcomes(warm.session), cold: outcomes(cold.session), state: [warm.session.getEngine('app').getTopicState('spin'), cold.session.getEngine('app').getTopicState('spin')] }
  }

  it('charges a wasm call per WASM_INSTRUCTIONS_PER_FUEL, as the sandbox meters it: identical on a warm replica and a cold replay', async () => {
    // ~2.41M metered instructions: 241 units of 10,000 (2.41M fuel at one per instruction, over the
    // default budget), plus 6 JS ticks at weight 4
    const atDefault = await wasmFact(undefined, 300_000)
    const usage = { wasmOps: 241, jsTicks: 6, sqlSteps: 0, pageReads: 0, pageWrites: 0, casBytes: 0, bytesHashed: 0, sigVerifies: 0 }
    expect(atDefault.provisional).toMatchObject({ status: 'accepted', usage, totalFuel: 265 })
    expect(atDefault.warm).toEqual([{ status: 'accepted', usage, totalFuel: 265 }])
    expect(atDefault.cold).toEqual(atDefault.warm)
    expect(atDefault.state).toEqual([300_000, 300_000])
    const cost = 265
    // A domain that declares just the call's cost admits it; one under it refuses it as fuel exhausted, alike on both
    const declared = await wasmFact(cost, 300_000)
    expect(declared.warm).toEqual([{ status: 'accepted', usage, totalFuel: cost }])
    expect(declared.cold).toEqual(declared.warm)
    const tight = await wasmFact(cost - 100, 300_000)
    expect(tight.provisional?.status).toBe('fuel_exhausted')
    expect(tight.warm).toEqual([{ status: 'fuel_exhausted', usage: expect.anything(), totalFuel: cost - 100 }])
    expect(tight.cold).toEqual(tight.warm)
    expect(tight.state).toEqual([0, 0])
  }, 120_000)
})

it('encodes only the visible slice of a binary field, using identical tagged base64 on every platform', () => {
  for (const n of [0, 1, 2, 3, 511, 512, 32768, 65537]) {
    const data = Uint8Array.from({ length:n+9 }, (_,i) => i % 251).subarray(3,n+3)
    const wire = encodeLogWire(data)
    expect(wire).toBe(JSON.stringify({ [n < 512 ? '$b' : '$B']: Buffer.from(data).toString('base64') }))
    expect(decodeLogWire(wire)).toEqual(data)
  }
})
