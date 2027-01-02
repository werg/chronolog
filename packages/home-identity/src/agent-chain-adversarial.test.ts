/** Attacks on standing agent sign-in chains: each of these was accepted once. */
import { describe, expect, it } from 'vitest'
import {
  agentPowerLinkUnsignedBytes,
  agentRekeyHashHex,
  appendAgentRekey,
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_VOTING_MEMBER,
  bytesToHex,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  DEFAULT_MAX_ROLL_AGE_MS,
  deriveFacetDeviceKey,
  GUEST,
  hexToBytes,
  HomeIdentity,
  isMeant,
  linkPowerIdHex,
  markToUuid,
  MembershipRoll,
  NOT_HELD,
  rollSubjectCommitment,
  signAgentPowerLink,
  signAgentRekey,
  signAgentSignIn,
  signBytes,
  signNamedSignIn,
  signPowerRevocation,
  signZkPseudonymSignIn,
  standingParentIdHex,
  verifyAgentRekey,
  verifyPowerRevocation,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  type HomeSignInChallenge,
  type MlDsaKeyPair,
  type NamedStandingParent,
  type Narrowing,
  type Power,
  type RevocationQuery,
  type SignedAgentPowerLink,
  type StandingAgentChain,
  type VerifySignInOptions,
  type VouchedStandingParent,
  type ZkFacetCredential,
  type ZkPseudonymStandingParent,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const RP = 'https://namlu.test'
const PLACE = 'space/x'
const ALICE = '11111111-1111-4111-8111-111111111111'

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
const key = (name: string): MlDsaKeyPair => createDeviceIdentity(name).homeSigning
const hex = (k: MlDsaKeyPair): string => bytesToHex(k.publicKey)
const ownAccount = (k: MlDsaKeyPair): string => markToUuid(k.keyId)

/** A link signed by hand, with whatever the signer likes in it. */
function forge(issuer: MlDsaKeyPair, context: string, fields: {
  readonly agent: MlDsaKeyPair
  readonly agentAccountId?: string
  readonly powers: readonly Power[]
  readonly issuedAtMs: number
}): SignedAgentPowerLink {
  const unsigned = {
    version: 1 as const,
    issuerPublicKeyHex: hex(issuer),
    agentAccountId: fields.agentAccountId ?? ownAccount(fields.agent),
    agentPublicKeyHex: hex(fields.agent),
    label: 'forged',
    powers: fields.powers,
    issuedAtMs: fields.issuedAtMs,
  }
  return {
    ...unsigned,
    rekeys: [],
    signatureHex: bytesToHex(signBytes(issuer, 'chronolog/agent-power-link/v1:', agentPowerLinkUnsignedBytes(unsigned, context))),
  }
}

function setup(place = PLACE) {
  const now = Date.now()
  const issuer = key('Issuer')
  const parent: VouchedStandingParent = { kind: 'vouched', issuerPublicKeyHex: hex(issuer), accountId: ALICE, issuedAtMs: now - HOUR }
  const challenge = (more: Partial<Parameters<typeof createSignInChallenge>[0]> = {}): HomeSignInChallenge => createSignInChallenge({
    rp: RP,
    place,
    rollLogId: 'roll',
    trustedRollSignerPublicKeyHex: 'ab'.repeat(32),
    nowMs: now,
    ...more,
  })
  const options: VerifySignInOptions = { nowMs: now, expectedRp: RP, trustedVouchIssuers: [hex(issuer)], isRevoked: () => false }
  return { now, issuer, parent, challenge, options }
}

const verify = (ch: HomeSignInChallenge, chain: StandingAgentChain, agentKey: MlDsaKeyPair, options: VerifySignInOptions) =>
  verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain, agentKey }), options)

/** What a relying party keeps of rekeys: a key that was rotated out goes on only as what it was rotated to. */
function rekeyGuard(): (query: RevocationQuery) => boolean {
  const superseded = new Map<string, string>()
  return (query) => {
    if (query.targetKind !== 'key') return false
    if (query.role !== 'superseded_rekey') return superseded.has(query.targetIdHex)
    const seen = superseded.get(query.targetIdHex)
    if (seen !== undefined && seen !== query.rekeyToKeyIdHex) return true
    superseded.set(query.targetIdHex, query.rekeyToKeyIdHex!)
    return false
  }
}

describe('attacks on standing agent chains', () => {
  it('hands out no powers that a link merely claims', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent'), helper = key('Helper')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], '/', { until: now + HOUR, lends: 1 })] })
    const link1 = signAgentPowerLink({ issuerKey: agent, parent: { powerIdHex: linkPowerIdHex(link0, parent) }, agentPublicKey: helper.publicKey, label: 'h', issuedAtMs: now - 1, powers: [lend(['*'], '/', { until: now + DAY })] })
    const res = await verify(challenge(), { version: 1, parent, links: [link0, link1] }, helper, options)
    expect(res.ok).toBe(true)
    if (!res.ok) return
    expect(res.identity.rights.can('write', PLACE, now)).toBe(false)
    // The link says `*` for a day. Only what the engine works out may be read from the identity
    expect(res.identity).not.toHaveProperty('powers')
  })

  it('lets no signer choose whose account its agent is', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent'), helper = key('Helper'), victim = key('Victim')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    for (const claimed of [ownAccount(victim), ALICE, ownAccount(agent)]) {
      const link1 = forge(agent, linkPowerIdHex(link0, parent), { agent: helper, agentAccountId: claimed, issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
      const res = await verify(challenge(), { version: 1, parent, links: [link0, link1] }, helper, options)
      expect(res).toEqual({ ok: false, reason: 'agent_account_invalid' })
    }
    // A person's own device is no more trusted with it than an agent is
    const named = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) } as const
    const stolen = forge(issuer, standingParentIdHex(named), { agent, agentAccountId: ownAccount(victim), issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const res = await verify(challenge(), { version: 1, parent: named, links: [stolen] }, agent, { ...options, verifyNamedDevice: () => ({ validUntilMs: now + DAY }) })
    expect(res).toEqual({ ok: false, reason: 'agent_account_invalid' })
  })

  it('lets a rotated-out key make no new helper, and keeps those that the rekey names', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const k1 = key('K1'), k2 = key('K2'), helper = key('Helper'), thief = key('Thief')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: k1.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const id0 = linkPowerIdHex(link0, parent)
    const early = signAgentPowerLink({ issuerKey: k1, parent: { powerIdHex: id0 }, agentPublicKey: helper.publicKey, label: 'h', issuedAtMs: now - 30 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const rekey = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k1, toKey: k2, keeps: [linkPowerIdHex(early, id0)], rotatedAtMs: now - 60_000 })
    const rotated = appendAgentRekey({ version: 1, parent, links: [link0] }, rekey).links[0]!
    const guard = { ...options, isRevoked: rekeyGuard() }

    expect((await verify(challenge(), { version: 1, parent, links: [rotated] }, k2, guard)).ok).toBe(true)
    expect((await verify(challenge(), { version: 1, parent, links: [rotated, early] }, helper, guard)).ok).toBe(true)
    // Made after the rotation with the old key, and dated before it
    const late = signAgentPowerLink({ issuerKey: k1, parent: { powerIdHex: id0 }, agentPublicKey: thief.publicKey, label: 't', issuedAtMs: now - 2 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    expect(await verify(challenge(), { version: 1, parent, links: [rotated, late] }, thief, guard)).toEqual({ ok: false, reason: 'agent_helper_not_kept' })
    // Without the rekey the old key is the current one again, which whoever saw the rekey refuses
    expect(await verify(challenge(), { version: 1, parent, links: [link0, late] }, thief, guard)).toEqual({ ok: false, reason: 'agent_revoked' })
    // Nor can the list be changed on the way
    const padded = { ...rotated, rekeys: [{ ...rekey, keeps: [...rekey.keeps, linkPowerIdHex(late, id0)].sort() }] }
    expect(await verify(challenge(), { version: 1, parent, links: [padded, late] }, thief, guard)).toEqual({ ok: false, reason: 'agent_rekey_invalid' })
  })

  it('lets a rotated-out key end nothing that came after it', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const k1 = key('K1'), k2 = key('K2')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: k1.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const chain = appendAgentRekey({ version: 1, parent, links: [link0] }, signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k1, toKey: k2, keeps: [], rotatedAtMs: now - 60_000 }))
    const queries: RevocationQuery[] = []
    const res = await verify(challenge(), chain, k2, { ...options, isRevoked: (q) => { queries.push(q); return false } })
    expect(res.ok).toBe(true)
    const endedBy = (target: string): readonly string[] => {
      const q = queries.find(x => x.targetKind !== 'made_by' && x.targetIdHex === target)
      return q === undefined || q.targetKind === 'made_by' ? [] : q.endedBy
    }
    expect(endedBy(k2.keyIdHex)).toEqual([issuer.keyIdHex, k2.keyIdHex])
    expect(endedBy(linkPowerIdHex(link0, parent))).toEqual([issuer.keyIdHex, k2.keyIdHex])
    expect(endedBy(k1.keyIdHex)).toEqual([issuer.keyIdHex, k1.keyIdHex, k2.keyIdHex])
  })

  it('takes no chain that lasts past 31 days without asking what is revoked', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + 3650 * DAY })] })
    const chain: StandingAgentChain = { version: 1, parent, links: [link0] }
    const { isRevoked: _none, ...blind } = options
    expect(await verify(challenge({ maxAgentDelegationMs: null }), chain, agent, blind)).toEqual({ ok: false, reason: 'standing_chain_requires_revocation_check' })
    expect(await verify(challenge({ maxAgentDelegationMs: 4000 * DAY }), chain, agent, blind)).toEqual({ ok: false, reason: 'agent_delegation_too_long' })
    expect((await verify(challenge({ maxAgentDelegationMs: null }), chain, agent, options)).ok).toBe(true)
  })

  it('takes the chain as the agent signed it, with every rekey', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const k1 = key('K1'), k2 = key('K2'), helper = key('Helper')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: k1.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const id0 = linkPowerIdHex(link0, parent)
    const link1 = signAgentPowerLink({ issuerKey: k1, parent: { powerIdHex: id0 }, agentPublicKey: helper.publicKey, label: 'h', issuedAtMs: now - 30 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const chain = appendAgentRekey({ version: 1, parent, links: [link0, link1] }, signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k1, toKey: k2, keeps: [linkPowerIdHex(link1, id0)], rotatedAtMs: now - 60_000 }), 0)
    const ch = challenge()
    const signed = signAgentSignIn({ challenge: ch, chain, agentKey: helper })
    expect((await verifySignInWithHome(ch, signed, options)).ok).toBe(true)
    // Somebody on the way takes the rekey out
    const stripped = { ...signed, chain: { ...signed.chain, links: [link0, link1] } }
    expect(await verifySignInWithHome(ch, stripped, options)).toEqual({ ok: false, reason: 'invalid_agent_signature' })
  })

  it('takes no vouched chain where an audience is asked that a vouch says nothing about', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const res = await verify(challenge({ audience: 'voting_member' }), { version: 1, parent, links: [link0] }, agent, options)
    expect(res).toEqual({ ok: false, reason: 'vouched_audience_not_proven' })
  })

  it('holds a named standing parent to the roll epoch that the challenge asks for', async () => {
    const { now, issuer, challenge, options } = setup()
    const agent = key('Agent')
    const parent = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) } as const
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const chain: StandingAgentChain = { version: 1, parent, links: [link0] }
    const ch = challenge({ minRollEpoch: 10 })
    const at = (rollEpoch?: number): VerifySignInOptions => ({ ...options, verifyNamedDevice: () => ({ validUntilMs: now + DAY, ...(rollEpoch === undefined ? {} : { rollEpoch }) }) })
    expect(await verify(ch, chain, agent, at(9))).toEqual({ ok: false, reason: 'roll_epoch_too_old' })
    expect(await verify(ch, chain, agent, at())).toEqual({ ok: false, reason: 'roll_epoch_too_old' })
    expect((await verify(ch, chain, agent, at(10))).ok).toBe(true)
  })

  it('answers no question about rights without being told the time', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const res = await verify(challenge(), { version: 1, parent, links: [link0] }, agent, options)
    expect(res.ok).toBe(true)
    if (!res.ok) return
    // Whoever keeps the identity for a session must not go on asking as of the sign-in
    const rights = res.identity.rights as unknown as { can(word: string, place: string): boolean }
    expect(() => rights.can('read', PLACE)).toThrow(/atMs/u)
  })

  it('signs the label of a pseudonym and ends its rights with its membership proof', async () => {
    const now = Date.now()
    const season = '2027-W01'
    const roll = MembershipRoll.create('roll-adversarial-zk')
    const laptop = createDeviceIdentity('Laptop')
    const agent = key('AnonAgent')
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, new Uint8Array(32).fill(1)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: [{ who: GUEST, may: ['read'], at: PLACE }], atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
    const credential = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: PLACE,
      season,
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const ch = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const options: VerifySignInOptions = { nowMs: now, expectedRp: RP, runtime, isRevoked: () => false }

    const signed = signZkPseudonymSignIn({ challenge: ch, credential, deviceFacetKey: facetKey, displayLabel: 'me' })
    const res = await verifySignInWithHome(ch, signed, options)
    expect(res.ok).toBe(true)
    expect(await verifySignInWithHome(ch, { ...signed, displayLabel: 'somebody else' }, options)).toEqual({ ok: false, reason: 'invalid_device_signature' })

    const parent = { kind: 'zk_pseudonym', credential } as const
    const link0 = signAgentPowerLink({ issuerKey: facetKey, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['read'], PLACE, { until: now + 30 * DAY })] })
    const asAgent = await verify(ch, { version: 1, parent, links: [link0] }, agent, options)
    expect(asAgent.ok).toBe(true)
    for (const verified of [res, asAgent]) {
      if (!verified.ok) continue
      const until = verified.identity.membershipValidUntilMs
      expect(until).toBeLessThan(credential.seasonEndMs)
      expect(verified.identity.rights.can('read', PLACE, until)).toBe(true)
      expect(verified.identity.rights.can('read', PLACE, until + 1)).toBe(false)
    }
    roll.release()
  })

  it('rejects non-canonical uppercase hex so markHex, keys, and revocations cannot be bypassed', async () => {
    const now = Date.now()
    const season = '2027-W01'
    const roll = MembershipRoll.create('roll-adversarial-hex')
    const laptop = createDeviceIdentity('Laptop')
    const agent = key('AnonAgent')
    const aliceSalt = new Uint8Array(32).fill(7)
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: [give(['read'], PLACE)], atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })
    // Use non-zero byte `0xab` so uppercasing `proofHex` genuinely changes case
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const cred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: PLACE,
      season,
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const upperMark = cred.markHex.toUpperCase()
    expect(upperMark).not.toBe(cred.markHex)
    const ch = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })

    let barChecks = 0
    const barredOpts: VerifySignInOptions = {
      nowMs: now,
      expectedRp: RP,
      runtime,
      isRevoked: () => false,
      isMarkBarred: (_p, m) => { barChecks++; return m === cred.markHex },
    }

    // Direct ZK sign-in with uppercased markHex must NEVER bypass isMarkBarred
    const upperMarkCred: ZkFacetCredential = { ...cred, markHex: upperMark }
    const signedUpperMark = signZkPseudonymSignIn({ challenge: ch, credential: upperMarkCred, deviceFacetKey: facetKey })
    expect(await verifySignInWithHome(ch, signedUpperMark, barredOpts)).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(barChecks).toBe(0)

    // Other uppercased hex fields on direct ZK sign-in
    const signedGood = signZkPseudonymSignIn({ challenge: ch, credential: cred, deviceFacetKey: facetKey })
    expect(await verifySignInWithHome(ch, { ...signedGood, signatureHex: signedGood.signatureHex.toUpperCase() }, barredOpts)).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(await verifySignInWithHome(ch, { ...signedGood, credential: { ...cred, proofHex: cred.proofHex.toUpperCase() } }, barredOpts)).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(await verifySignInWithHome(ch, { ...signedGood, credential: { ...cred, rollPoint: { ...cred.rollPoint, signatureHex: cred.rollPoint.signatureHex.toUpperCase() } } }, barredOpts)).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(await verifySignInWithHome(ch, { ...signedGood, credential: { ...cred, deviceFacetPublicKeyHex: cred.deviceFacetPublicKeyHex.toUpperCase() } }, barredOpts)).toEqual({ ok: false, reason: 'malformed_hex' })

    // ZkPseudonymStandingParent with uppercased markHex cannot bypass isMarkBarred
    const parent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: cred }
    const link0 = signAgentPowerLink({ issuerKey: facetKey, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const agentSigned = signAgentSignIn({ challenge: ch, chain: { version: 1, parent, links: [link0] }, agentKey: agent })
    const agentUpperMark = { ...agentSigned, chain: { ...agentSigned.chain, parent: { kind: 'zk_pseudonym' as const, credential: upperMarkCred } } }
    expect(await verifySignInWithHome(ch, agentUpperMark, barredOpts)).toEqual({ ok: false, reason: 'parent_malformed_hex' })
    expect(barChecks).toBe(0)

    // Uppercased hex in ZK device revocation, agent rekey, power revocation, and named sign-in
    const zkRev = await alice.home.createZkDeviceRevocation({
      facetId: 'anon',
      place: PLACE,
      seasonEndMs: now + 14 * DAY,
      targetDeviceKeyIdHex: facetKey.keyIdHex,
      rotatedSecrets: alice.secrets,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      validAtMs: now,
      runtime,
    })
    expect(await verifyZkDeviceRevocation({ ...zkRev, markHex: zkRev.markHex.toUpperCase() }, {
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      place: PLACE,
      nowMs: now,
      runtime,
    })).toEqual({ ok: false, reason: 'malformed_hex' })

    const k2 = key('K2')
    const rekey = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: agent, toKey: k2, keeps: [], rotatedAtMs: now })
    expect(verifyAgentRekey({ ...rekey, fromPublicKeyHex: rekey.fromPublicKeyHex.toUpperCase() }, now)).toBe(false)
    expect(verifyAgentRekey({ ...rekey, signatureHex: rekey.signatureHex.toUpperCase() }, now)).toBe(false)

    const pRev = signPowerRevocation({ issuerKey: agent, targetKind: 'key', targetIdHex: agent.keyIdHex, revokedAtMs: now })
    expect(verifyPowerRevocation({ ...pRev, issuerPublicKeyHex: pRev.issuerPublicKeyHex.toUpperCase() }, { endedBy: [agent.keyIdHex] })).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(verifyPowerRevocation({ ...pRev, signatureHex: pRev.signatureHex.toUpperCase() }, { endedBy: [agent.keyIdHex] })).toEqual({ ok: false, reason: 'malformed_hex' })

    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: ALICE, subjectSalt: aliceSalt })!
    const namedSigned = signNamedSignIn({ challenge: ch, accountId: ALICE, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    expect(await verifySignInWithHome(ch, { ...namedSigned, devicePublicKeyHex: namedSigned.devicePublicKeyHex.toUpperCase() }, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'malformed_hex' })
    expect(await verifySignInWithHome(ch, { ...namedSigned, rollPoint: { ...namedSigned.rollPoint, signatureHex: namedSigned.rollPoint.signatureHex.toUpperCase() } }, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'malformed_hex' })

    roll.release()
  })

  it('requires exact place equality for ZkPseudonymStandingParent to prevent Sybil and ban evasion', async () => {
    const now = Date.now()
    const season = '2027-W01'
    const roll = MembershipRoll.create('roll-adversarial-zk-place')
    const laptop = createDeviceIdentity('Laptop')
    const agent = key('SybilAgent')
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, new Uint8Array(32).fill(2)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const bundle = roll.exportPublicSeatsBundle()
    const chSpace = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, maxPseudonymsPerHuman: 1, nowMs: now })
    const opts: VerifySignInOptions = { nowMs: now, expectedRp: RP, runtime, isRevoked: () => false }

    // Ancestor places ('/', '*', 'space', 'space/*') each produce a distinct mark and MUST NOT sign into 'space/x'
    for (const ancestorPlace of ['/', '*', 'space', 'space/*']) {
      const fKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: ancestorPlace, season })
      const cred = await alice.home.mintZkFacetCredential({
        facetId: 'anon',
        targetDevice: { deviceId: laptop.deviceId, facetKeyPair: fKey },
        place: ancestorPlace,
        season,
        seasonEndMs: now + 14 * DAY,
        powers: [give(['read'], ancestorPlace)],
        publicSeatsBundle: bundle,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        secrets: alice.secrets,
        validAtMs: now,
        runtime,
      })
      const parent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: cred }
      const link0 = signAgentPowerLink({ issuerKey: fKey, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
      expect(await verify(chSpace, { version: 1, parent, links: [link0] }, agent, opts)).toEqual({ ok: false, reason: 'place_mismatch' })
    }

    // Exact match succeeds, while presenting 'space/x' to a sub-place 'space/x/cas/a' is also refused
    const exactKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })
    const exactCred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: exactKey },
      place: PLACE,
      season,
      seasonEndMs: now + 14 * DAY,
      powers: [give(['read'], PLACE)],
      publicSeatsBundle: bundle,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const exactParent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: exactCred }
    const exactLink = signAgentPowerLink({ issuerKey: exactKey, parent: exactParent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    expect((await verify(chSpace, { version: 1, parent: exactParent, links: [exactLink] }, agent, opts)).ok).toBe(true)

    const chSub = createSignInChallenge({ rp: RP, place: `${PLACE}/cas/a`, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, maxPseudonymsPerHuman: 1, nowMs: now })
    expect(await verify(chSub, { version: 1, parent: exactParent, links: [exactLink] }, agent, opts)).toEqual({ ok: false, reason: 'place_mismatch' })

    roll.release()
  })

  it('binds ZkPseudonymStandingParent audience, powers, seasonEndMs, and chainDigestHex against parent swapping', async () => {
    const now = Date.now()
    const season = '2027-W01'
    const roll = MembershipRoll.create('roll-adversarial-zk-swap')
    const laptop = createDeviceIdentity('Laptop')
    const agent = key('SwapAgent')
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, new Uint8Array(32).fill(3)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: [give(['read', 'write'], PLACE)], atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const bundle = roll.exportPublicSeatsBundle()

    const mintWith = (more: { readonly powers?: readonly Power[]; readonly audience?: string; readonly seasonEndMs?: number }) =>
      alice.home.mintZkFacetCredential({
        facetId: 'anon',
        targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
        place: PLACE,
        season,
        seasonEndMs: more.seasonEndMs ?? now + 7 * DAY,
        powers: more.powers ?? [give(['read'], PLACE)],
        audience: more.audience ?? AUDIENCE_CURRENT_MEMBER,
        publicSeatsBundle: bundle,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        secrets: alice.secrets,
        validAtMs: now,
        runtime,
      })

    const credNarrow = await mintWith({})
    const credWide = await mintWith({ powers: [give(['read', 'write'], PLACE)] })
    const credVoting = await mintWith({ audience: AUDIENCE_VOTING_MEMBER })
    const credLong = await mintWith({ seasonEndMs: now + 14 * DAY })

    const parentNarrow: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: credNarrow }
    const link0 = signAgentPowerLink({ issuerKey: facetKey, parent: parentNarrow, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['*'], PLACE, { until: now + 14 * DAY })] })

    const ch = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const chVoting = createSignInChallenge({ rp: RP, place: PLACE, audience: AUDIENCE_VOTING_MEMBER, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const opts: VerifySignInOptions = { nowMs: now, expectedRp: RP, runtime, isRevoked: () => false }

    // Swapping credential for wider powers, stronger audience, or longer seasonEndMs breaks link0's parent binding!
    expect(await verify(ch, { version: 1, parent: { kind: 'zk_pseudonym', credential: credWide }, links: [link0] }, agent, opts)).toEqual({ ok: false, reason: 'agent_delegation_invalid' })
    expect(await verify(chVoting, { version: 1, parent: { kind: 'zk_pseudonym', credential: credVoting }, links: [link0] }, agent, opts)).toEqual({ ok: false, reason: 'agent_delegation_invalid' })
    expect(await verify(ch, { version: 1, parent: { kind: 'zk_pseudonym', credential: credLong }, links: [link0] }, agent, opts)).toEqual({ ok: false, reason: 'agent_delegation_invalid' })

    // Tampering credential.season after agent signs fails chainDigestHex verification
    const signed = signAgentSignIn({ challenge: ch, chain: { version: 1, parent: parentNarrow, links: [link0] }, agentKey: agent })
    const tamperedSeason = { ...signed, chain: { ...signed.chain, parent: { kind: 'zk_pseudonym' as const, credential: { ...credNarrow, season: '2027-W99' } } } }
    expect(await verifySignInWithHome(ch, tamperedSeason, opts)).toEqual({ ok: false, reason: 'invalid_agent_signature' })

    roll.release()
  })

  it('chains consecutive rekeys with prevRekeyHashHex and pins rekeyDigestHex against retired-key collusion', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const k0 = key('K0'), k1 = key('K1'), k2 = key('K2'), goodHelper = key('GoodHelper'), evilHelper = key('EvilHelper')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: k0.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const id0 = linkPowerIdHex(link0, parent)
    const linkGood = signAgentPowerLink({ issuerKey: k0, parent: { powerIdHex: id0 }, agentPublicKey: goodHelper.publicKey, label: 'good', issuedAtMs: now - 50 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const linkEvil = signAgentPowerLink({ issuerKey: k0, parent: { powerIdHex: id0 }, agentPublicKey: evilHelper.publicKey, label: 'evil', issuedAtMs: now - 45 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const pidGood = linkPowerIdHex(linkGood, id0)
    const pidEvil = linkPowerIdHex(linkEvil, id0)

    const rekey01 = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k0, toKey: k1, keeps: [pidGood], rotatedAtMs: now - 30 * 60_000 })
    const rekey12 = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k1, toKey: k2, keeps: [], prevRekeyHashHex: agentRekeyHashHex(rekey01), rotatedAtMs: now - 10 * 60_000 })

    // appendAgentRekey rejects prevRekeyHashHex on first rekey and missing/mismatched prevRekeyHashHex on second rekey
    const badFirst = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k0, toKey: k1, keeps: [], prevRekeyHashHex: 'ab'.repeat(32), rotatedAtMs: now - 30 * 60_000 })
    expect(() => appendAgentRekey({ version: 1, parent, links: [link0] }, badFirst)).toThrow(/first rekey/)
    const unchainedSecond = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k1, toKey: k2, keeps: [], rotatedAtMs: now - 10 * 60_000 })
    const step1 = appendAgentRekey({ version: 1, parent, links: [link0] }, rekey01)
    expect(() => appendAgentRekey(step1, unchainedSecond)).toThrow(/prevRekeyHashHex/)

    // Valid 2-step rekey succeeds for K2 and for kept helper
    const step2 = appendAgentRekey(step1, rekey12)
    expect((await verify(challenge(), step2, k2, options)).ok).toBe(true)
    expect((await verify(challenge(), { version: 1, parent, links: [step2.links[0]!, linkGood] }, goodHelper, options)).ok).toBe(true)

    // Colluding retired K0 + K1 forge rekey01Evil adding pidEvil in front of honest rekey12 -> refused even on a stateless verifier!
    const rekey01Evil = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k0, toKey: k1, keeps: [pidGood, pidEvil], rotatedAtMs: now - 30 * 60_000 })
    const forgedLink0: SignedAgentPowerLink = { ...link0, rekeys: [rekey01Evil, rekey12] }
    expect(await verify(challenge(), { version: 1, parent, links: [forgedLink0, linkEvil] }, evilHelper, options)).toEqual({ ok: false, reason: 'agent_rekey_invalid' })

    // 1-step equivocation (same toKey K1, altered keeps) is caught by a verifier pinning rekeyDigestHex
    const seenDigests = new Map<string, string>()
    const digestGuard: VerifySignInOptions = {
      ...options,
      isRevoked: (q) => {
        if (q.targetKind !== 'key') return false
        if (q.role !== 'superseded_rekey') return seenDigests.has(q.targetIdHex)
        const digest = q.rekeyDigestHex ?? ''
        const prev = seenDigests.get(q.targetIdHex)
        if (prev !== undefined && prev !== digest) return true
        seenDigests.set(q.targetIdHex, digest)
        return false
      },
    }
    expect((await verify(challenge(), step1, k1, digestGuard)).ok).toBe(true)
    const equivocatedLink0: SignedAgentPowerLink = { ...link0, rekeys: [rekey01Evil] }
    expect(await verify(challenge(), { version: 1, parent, links: [equivocatedLink0, linkEvil] }, evilHelper, digestGuard)).toEqual({ ok: false, reason: 'agent_revoked' })
  })

  it('forbids reusing any key across links or reusing the parent key as an agent key', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const k0 = key('K0'), k1 = key('K1'), h0 = key('H0')

    // Reusing parent key as link0's agent key is refused
    const parentReuse = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: issuer.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    expect(await verify(challenge(), { version: 1, parent, links: [parentReuse] }, issuer, options)).toEqual({ ok: false, reason: 'agent_key_reused' })

    // Reusing retired K0 (from link0: K0 -> K1) as link1's agent key is refused
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: k0.publicKey, label: 'a', issuedAtMs: now - HOUR, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const id0 = linkPowerIdHex(link0, parent)
    const link1ReusesK0 = signAgentPowerLink({ issuerKey: k0, parent: { powerIdHex: id0 }, agentPublicKey: k0.publicKey, label: 'h', issuedAtMs: now - 40 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const rekey01 = signAgentRekey({ agentAccountId: link0.agentAccountId, fromKey: k0, toKey: k1, keeps: [linkPowerIdHex(link1ReusesK0, id0)], rotatedAtMs: now - 20 * 60_000 })
    const rotatedLink0 = appendAgentRekey({ version: 1, parent, links: [link0] }, rekey01).links[0]!
    expect(await verify(challenge(), { version: 1, parent, links: [rotatedLink0, link1ReusesK0] }, k0, options)).toEqual({ ok: false, reason: 'agent_key_reused' })

    // Rekeying link1 from H0 to link0's retired K0 is refused both by appendAgentRekey and verifySignInWithHome
    const link1Ok = signAgentPowerLink({ issuerKey: k1, parent: { powerIdHex: id0 }, agentPublicKey: h0.publicKey, label: 'h', issuedAtMs: now - 10 * 60_000, powers: [lend(['read'], PLACE, { until: now + DAY })] })
    const badHelperRekey = signAgentRekey({ agentAccountId: link1Ok.agentAccountId, fromKey: h0, toKey: k0, keeps: [], rotatedAtMs: now - 5 * 60_000 })
    expect(() => appendAgentRekey({ version: 1, parent, links: [rotatedLink0, link1Ok] }, badHelperRekey, 1)).toThrow(/cannot reuse a prior key/)
    const wireChain: StandingAgentChain = { version: 1, parent, links: [rotatedLink0, { ...link1Ok, rekeys: [badHelperRekey] }] }
    expect(await verify(challenge(), wireChain, k0, options)).toEqual({ ok: false, reason: 'agent_rekey_key_reused' })
  })

  it('never invokes isRevoked or isMarkBarred on unauthenticated or escalated assertions', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent'), helper = key('Helper')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const ch = challenge()

    let revCalls = 0
    const spyOpts: VerifySignInOptions = { ...options, isRevoked: () => { revCalls++; return false } }

    // Forged terminal agent signature must fail before isRevoked is ever consulted
    const goodSigned = signAgentSignIn({ challenge: ch, chain: { version: 1, parent, links: [link0] }, agentKey: agent })
    const badSig = (goodSigned.signatureHex.startsWith('0') ? '1' : '0') + goodSigned.signatureHex.slice(1)
    expect(await verifySignInWithHome(ch, { ...goodSigned, signatureHex: badSig }, spyOpts)).toEqual({ ok: false, reason: 'invalid_agent_signature' })
    expect(revCalls).toBe(0)

    // Escalated link must fail before isRevoked is ever consulted
    const badHelper = signAgentPowerLink({ issuerKey: agent, parent: { powerIdHex: linkPowerIdHex(link0, parent) }, agentPublicKey: helper.publicKey, label: 'h', issuedAtMs: now - 1, powers: [lend(['write'], PLACE, { until: now + HOUR })] })
    expect(await verify(ch, { version: 1, parent, links: [link0, badHelper] }, helper, spyOpts)).toEqual({ ok: false, reason: 'agent_power_escalation' })
    expect(revCalls).toBe(0)

    // Direct ZK sign-in with forged signature must fail before isMarkBarred or isRevoked is consulted
    const roll = MembershipRoll.create('roll-adversarial-deferred')
    const laptop = createDeviceIdentity('Laptop')
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, new Uint8Array(32).fill(4)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: [give(['read'], PLACE)], atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season: '2027-W01' })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const cred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: PLACE,
      season: '2027-W01',
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const zkCh = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    let barCalls = 0
    const zkSpyOpts: VerifySignInOptions = { nowMs: now, expectedRp: RP, runtime, isRevoked: () => { revCalls++; return false }, isMarkBarred: () => { barCalls++; return false } }
    const zkSigned = signZkPseudonymSignIn({ challenge: zkCh, credential: cred, deviceFacetKey: facetKey })
    const badZkSig = (zkSigned.signatureHex.startsWith('0') ? '1' : '0') + zkSigned.signatureHex.slice(1)
    expect(await verifySignInWithHome(zkCh, { ...zkSigned, signatureHex: badZkSig }, zkSpyOpts)).toEqual({ ok: false, reason: 'invalid_device_signature' })
    expect(barCalls).toBe(0)
    expect(revCalls).toBe(0)

    const zkParent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: cred }
    const zkLink0 = signAgentPowerLink({ issuerKey: facetKey, parent: zkParent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const zkAgentSigned = signAgentSignIn({ challenge: zkCh, chain: { version: 1, parent: zkParent, links: [zkLink0] }, agentKey: agent })
    const badZkAgentSig = (zkAgentSigned.signatureHex.startsWith('0') ? '1' : '0') + zkAgentSigned.signatureHex.slice(1)
    expect(await verifySignInWithHome(zkCh, { ...zkAgentSigned, signatureHex: badZkAgentSig }, zkSpyOpts)).toEqual({ ok: false, reason: 'invalid_agent_signature' })
    expect(barCalls).toBe(0)
    expect(revCalls).toBe(0)

    roll.release()
  })

  it('fails closed on unverified tenure, secret age, roll epoch, audience, and NaN parameters', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')
    const linkV = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const chainV: StandingAgentChain = { version: 1, parent, links: [linkV] }

    // VouchedStandingParent fails closed on tenure, secret age, and minRollEpoch
    expect(await verify(challenge({ memberSinceMaxMinute: 100 }), chainV, agent, options)).toEqual({ ok: false, reason: 'tenure_requirement_not_met' })
    expect(await verify(challenge({ secretBeforeMinute: 100 }), chainV, agent, options)).toEqual({ ok: false, reason: 'secret_age_requirement_not_met' })
    expect(await verify(challenge({ minRollEpoch: 1 }), chainV, agent, options)).toEqual({ ok: false, reason: 'roll_epoch_too_old' })

    // NamedStandingParent fails closed on tenure, secret age, and unknown audience
    const namedParent: NamedStandingParent = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) }
    const linkN = signAgentPowerLink({ issuerKey: issuer, parent: namedParent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const chainN: StandingAgentChain = { version: 1, parent: namedParent, links: [linkN] }
    const namedOpts: VerifySignInOptions = { ...options, verifyNamedDevice: () => ({ validUntilMs: now + DAY, rollEpoch: 5 }) }
    expect(await verify(challenge({ memberSinceMaxMinute: 100 }), chainN, agent, namedOpts)).toEqual({ ok: false, reason: 'tenure_requirement_not_met' })
    expect(await verify(challenge({ secretBeforeMinute: 100 }), chainN, agent, namedOpts)).toEqual({ ok: false, reason: 'secret_age_requirement_not_met' })
    expect(await verify(challenge({ audience: 'vip_admin' }), chainN, agent, namedOpts)).toEqual({ ok: false, reason: 'unknown_audience' })

    // Direct NamedSignInAssertion fails closed on tenure and secret age
    const roll = MembershipRoll.create('roll-adversarial-req')
    const laptop = createDeviceIdentity('Laptop')
    const aliceSalt = new Uint8Array(32).fill(5)
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: ALICE, subjectSalt: aliceSalt })!
    const chTenure = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, memberSinceMaxMinute: 100, nowMs: now })
    const chSecret = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, secretBeforeMinute: 100, nowMs: now })
    const namedTenure = signNamedSignIn({ challenge: chTenure, accountId: ALICE, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    const namedSecret = signNamedSignIn({ challenge: chSecret, accountId: ALICE, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    expect(await verifySignInWithHome(chTenure, namedTenure, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'tenure_requirement_not_met' })
    expect(await verifySignInWithHome(chSecret, namedSecret, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'secret_age_requirement_not_met' })

    // NaN challenge / option parameters are rejected rather than bypassing numeric comparisons
    expect(await verify(challenge(), chainV, agent, { ...options, nowMs: Number.NaN })).toEqual({ ok: false, reason: 'invalid_time' })
    expect(await verify({ ...challenge(), maxAgentDelegationMs: Number.NaN }, chainV, agent, options)).toEqual({ ok: false, reason: 'invalid_challenge' })
    expect(await verify({ ...challenge(), minRollEpoch: Number.NaN }, chainN, agent, namedOpts)).toEqual({ ok: false, reason: 'roll_epoch_too_old' })
    const chNamed = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const namedOk = signNamedSignIn({ challenge: chNamed, accountId: ALICE, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    expect(await verifySignInWithHome({ ...chNamed, maxRollAgeMs: Number.NaN }, namedOk, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'invalid_challenge' })

    roll.release()
  })

  it('derives membershipValidUntilMs from rights.wasm and rejects stale proofs inside clock skew', async () => {
    const now = Math.floor(Date.now() / 60_000) * 60_000
    const issuer = key('Issuer'), agent = key('Agent'), helper = key('Helper')
    const parent: VouchedStandingParent = { kind: 'vouched', issuerPublicKeyHex: hex(issuer), accountId: ALICE, issuedAtMs: now - HOUR }
    const chA = createSignInChallenge({ rp: RP, place: 'space/a', rollLogId: 'roll', trustedRollSignerPublicKeyHex: 'ab'.repeat(32), nowMs: now })
    const opts: VerifySignInOptions = { nowMs: now, expectedRp: RP, trustedVouchIssuers: [hex(issuer)], isRevoked: () => false }

    // Multi-power link0 (`read` at space/a for 1s, `write` at space/b for 10d) + link1 claiming `read` at space/a for 10d
    const link0 = signAgentPowerLink({
      issuerKey: issuer,
      parent,
      agentPublicKey: agent.publicKey,
      label: 'a',
      issuedAtMs: now - 1000,
      powers: [
        lend(['read'], 'space/a', { until: now + 1000 }),
        lend(['write'], 'space/b', { until: now + 10 * DAY }),
      ],
    })
    const link1 = signAgentPowerLink({
      issuerKey: agent,
      parent: { powerIdHex: linkPowerIdHex(link0, parent) },
      agentPublicKey: helper.publicKey,
      label: 'h',
      issuedAtMs: now - 500,
      powers: [lend(['read'], 'space/a', { until: now + 10 * DAY })],
    })
    const resMulti = await verify(chA, { version: 1, parent, links: [link0, link1] }, helper, opts)
    expect(resMulti.ok).toBe(true)
    if (resMulti.ok) {
      expect(resMulti.identity.membershipValidUntilMs).toBe(now + 1000)
      expect(resMulti.identity.rights.can('read', 'space/a', now + 1000)).toBe(true)
      expect(resMulti.identity.rights.can('read', 'space/a', now + 1001)).toBe(false)
    }

    // NamedStandingParent with shorter-lived verifyNamedDevice.powers clamps membershipValidUntilMs via rights.wasm
    const namedParent: NamedStandingParent = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) }
    const namedLink0 = signAgentPowerLink({ issuerKey: issuer, parent: namedParent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1000, powers: [lend(['read'], 'space/a', { until: now + 10 * DAY })] })
    const resNamed = await verify(chA, { version: 1, parent: namedParent, links: [namedLink0] }, agent, {
      ...opts,
      verifyNamedDevice: () => ({ validUntilMs: now + 10 * DAY, powers: [give(['read'], 'space/a', { until: now + 1000 })] }),
    })
    expect(resNamed.ok).toBe(true)
    if (resNamed.ok) {
      expect(resNamed.identity.membershipValidUntilMs).toBe(now + 1000)
    }

    // Direct ZK pseudonym whose validAtMinute is 2 min past maxRollAgeMs (inside CLOCK_SKEW_MS) is refused
    const rollAt = now - DEFAULT_MAX_ROLL_AGE_MS + 60_000
    const staleValidAtMs = rollAt - 3 * 60_000 // validAtMinute + maxRollAgeMs === now - 2 min < now
    const roll = MembershipRoll.create('roll-adversarial-skew')
    const laptop = createDeviceIdentity('Laptop')
    const aliceSalt = new Uint8Array(32).fill(6)
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: staleValidAtMs })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: rollAt,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: staleValidAtMs })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', powers: [give(['read'], PLACE)], atMs: staleValidAtMs })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season: '2027-W01' })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const skewCred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: PLACE,
      season: '2027-W01',
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: staleValidAtMs,
      runtime,
    })
    const zkCh = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const zkSigned = signZkPseudonymSignIn({ challenge: zkCh, credential: skewCred, deviceFacetKey: facetKey })
    expect(await verifySignInWithHome(zkCh, zkSigned, { nowMs: now, expectedRp: RP, runtime })).toEqual({ ok: false, reason: 'membership_proof_stale' })

    // Direct named sign-in on untimed cohort AUDIENCE_ADMITTED is bounded by rollPoint.atMs + maxRollAgeMs
    const openedAdmitted = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_ADMITTED, { accountId: ALICE, subjectSalt: aliceSalt })!
    const chAdmitted = createSignInChallenge({ rp: RP, place: PLACE, audience: AUDIENCE_ADMITTED, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const namedAdmitted = signNamedSignIn({ challenge: chAdmitted, accountId: ALICE, handle: null, rollPoint: openedAdmitted.point, seatProof: openedAdmitted.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    const resAdmitted = await verifySignInWithHome(chAdmitted, namedAdmitted, { nowMs: now, expectedRp: RP })
    expect(resAdmitted.ok).toBe(true)
    if (resAdmitted.ok) {
      const expectedUntil = openedAdmitted.point.atMs + DEFAULT_MAX_ROLL_AGE_MS
      expect(resAdmitted.identity.membershipValidUntilMs).toBe(expectedUntil)
      expect(resAdmitted.identity.rights.can('read', PLACE, expectedUntil)).toBe(true)
      expect(resAdmitted.identity.rights.can('read', PLACE, expectedUntil + 1)).toBe(false)
    }

    roll.release()
  })

  it('rejects vouched link0 predating parent.issuedAtMs or impersonating responsibleId', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')

    expect(() => signAgentPowerLink({
      issuerKey: issuer,
      parent,
      agentPublicKey: agent.publicKey,
      label: 'early',
      issuedAtMs: parent.issuedAtMs - 1,
      powers: [lend(['read'], PLACE, { until: now + HOUR })],
    })).toThrow(/precede vouched parent/)

    expect(() => signAgentPowerLink({
      issuerKey: issuer,
      parent,
      agentAccountId: ALICE,
      agentPublicKey: agent.publicKey,
      label: 'impersonate',
      issuedAtMs: now - 1,
      powers: [lend(['read'], PLACE, { until: now + HOUR })],
    })).toThrow(/responsible accountId/)

    const predated = forge(issuer, standingParentIdHex(parent), { agent, issuedAtMs: parent.issuedAtMs - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    expect(await verify(challenge(), { version: 1, parent, links: [predated] }, agent, options)).toEqual({ ok: false, reason: 'agent_issuer_key_window_invalid' })

    const impersonator = forge(issuer, standingParentIdHex(parent), { agent, agentAccountId: ALICE, issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    expect(await verify(challenge(), { version: 1, parent, links: [impersonator] }, agent, options)).toEqual({ ok: false, reason: 'agent_account_invalid' })
  })

  it('handles unpaired surrogates, oversized power arrays, non-function isRevoked, and malformed revocation options without throwing', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const agent = key('Agent')
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 'a', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const ch = challenge()
    const baseSigned = signAgentSignIn({ challenge: ch, chain: { version: 1, parent, links: [link0] }, agentKey: agent })

    // Unpaired UTF-16 surrogates never crash CBOR encoding
    const badLabel = { ...baseSigned, chain: { ...baseSigned.chain, links: [{ ...link0, label: 'bad\ud800' }] } }
    const badAcct = { ...baseSigned, chain: { ...baseSigned.chain, links: [{ ...link0, agentAccountId: 'bad\ud800' }] } }
    const badParentAcct = { ...baseSigned, chain: { ...baseSigned.chain, parent: { ...parent, accountId: 'bad\ud800' } } }
    expect(await verifySignInWithHome(ch, badLabel, options)).toEqual({ ok: false, reason: 'malformed_assertion' })
    expect(await verifySignInWithHome(ch, badAcct, options)).toEqual({ ok: false, reason: 'malformed_assertion' })
    expect(await verifySignInWithHome(ch, badParentAcct, options)).toEqual({ ok: false, reason: 'malformed_assertion' })

    // Standing chain with non-function truthy `isRevoked` is refused
    const standingLink = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: agent.publicKey, label: 's', issuedAtMs: now - 1, powers: [lend(['read'], PLACE)] })
    const fakeIsRevoked = { ...options, isRevoked: true } as unknown as VerifySignInOptions
    expect(await verify(challenge({ maxAgentDelegationMs: null }), { version: 1, parent, links: [standingLink] }, agent, fakeIsRevoked)).toEqual({ ok: false, reason: 'standing_chain_requires_revocation_check' })

    // Oversized powers (> 64) on NamedSignInAssertion are rejected cleanly
    const roll = MembershipRoll.create('roll-adversarial-cap')
    const laptop = createDeviceIdentity('Laptop')
    const aliceSalt = new Uint8Array(32).fill(8)
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: ALICE, subjectSalt: aliceSalt })!
    const chNamed = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const namedSigned = signNamedSignIn({ challenge: chNamed, accountId: ALICE, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop.homeSigning, powers: DEFAULT_FACET_POWERS })
    const tooManyPowers = Array.from({ length: 65 }, (_, i) => give(['read'], `space/p${i}`))
    expect(await verifySignInWithHome(chNamed, { ...namedSigned, powers: tooManyPowers }, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'invalid_power' })

    // Malformed options in verifyPowerRevocation never throw
    const rev = signPowerRevocation({ issuerKey: agent, targetKind: 'key', targetIdHex: agent.keyIdHex, revokedAtMs: now })
    expect(verifyPowerRevocation(rev, null as unknown as { readonly endedBy: readonly string[] })).toEqual({ ok: false, reason: 'unauthorized_revocation_issuer' })

    roll.release()
  })

  it('refuses link splicing, reordering, middle-link omission, and parent-kind swapping', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const a0 = key('A0'), a1 = key('A1'), a2 = key('A2')

    const link0Narrow = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: a0.publicKey, label: 'a0-narrow', issuedAtMs: now - 3, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const link0Wide = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: a0.publicKey, label: 'a0-wide', issuedAtMs: now - 3, powers: [lend(['*'], PLACE, { until: now + HOUR })] })
    const id0Narrow = linkPowerIdHex(link0Narrow, parent)
    const link1 = signAgentPowerLink({ issuerKey: a0, parent: { powerIdHex: id0Narrow }, agentPublicKey: a1.publicKey, label: 'a1', issuedAtMs: now - 2, powers: [lend(['*'], PLACE, { until: now + HOUR })] })
    const id1 = linkPowerIdHex(link1, id0Narrow)
    const link2 = signAgentPowerLink({ issuerKey: a1, parent: { powerIdHex: id1 }, agentPublicKey: a2.publicKey, label: 'a2', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })

    // Reordered links [link1, link0]
    expect(await verify(challenge(), { version: 1, parent, links: [link1, link0Narrow] }, a0, options)).toEqual({ ok: false, reason: 'agent_chain_broken' })
    // Dropped middle link [link0, link2]
    expect(await verify(challenge(), { version: 1, parent, links: [link0Narrow, link2] }, a2, options)).toEqual({ ok: false, reason: 'agent_chain_broken' })
    // Spliced link1 (signed under narrow link0) onto wider link0 with the same a0 key
    expect(await verify(challenge(), { version: 1, parent, links: [link0Wide, link1] }, a1, options)).toEqual({ ok: false, reason: 'agent_delegation_invalid' })
    // Swapping parent kind (vouched -> named with exact same key & accountId)
    const namedParent: NamedStandingParent = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) }
    expect(await verify(challenge(), { version: 1, parent: namedParent, links: [link0Narrow] }, a0, { ...options, verifyNamedDevice: () => ({ validUntilMs: now + DAY }) })).toEqual({ ok: false, reason: 'agent_delegation_invalid' })
  })

  it('enforces PAGE_WORDS, device exclusion, lend limits, laws/tied inheritance, and cross-rp/place/audience/nonce replay', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const a0 = key('A0'), a1 = key('A1'), a2 = key('A2')

    // PAGE_WORDS (vouch, enter, host) and device cannot be lent under '*'
    for (const forbidden of ['vouch', 'enter', 'host', 'device']) {
      const badLink = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: a0.publicKey, label: forbidden, issuedAtMs: now - 1, powers: [lend([forbidden], '/', { until: now + HOUR })] })
      expect(await verify(challenge(), { version: 1, parent, links: [badLink] }, a0, options)).toEqual({ ok: false, reason: 'agent_power_escalation' })
    }

    // Child cannot raise `lends: 1` to `lends: 8` to spawn another hop, and inherits parent's `laws` and `tied: true`
    const lawA = 'aa'.repeat(32)
    const link0 = signAgentPowerLink({ issuerKey: issuer, parent, agentPublicKey: a0.publicKey, label: 'a0', issuedAtMs: now - 3, powers: [lend(['read'], PLACE, { until: now + HOUR, lends: 1, laws: [lawA], tied: true })] })
    const id0 = linkPowerIdHex(link0, parent)
    const link1 = signAgentPowerLink({ issuerKey: a0, parent: { powerIdHex: id0 }, agentPublicKey: a1.publicKey, label: 'a1', issuedAtMs: now - 2, powers: [lend(['read'], PLACE, { until: now + HOUR, lends: 8 })] })
    const id1 = linkPowerIdHex(link1, id0)
    const link2 = signAgentPowerLink({ issuerKey: a1, parent: { powerIdHex: id1 }, agentPublicKey: a2.publicKey, label: 'a2', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })

    const res1 = await verify(challenge(), { version: 1, parent, links: [link0, link1] }, a1, options)
    expect(res1.ok).toBe(true)
    if (res1.ok) {
      const via = res1.identity.rights.via('read', PLACE, now)
      expect(via.length).toBe(1)
      expect(via[0]!.laws).toEqual([lawA])
      expect(via[0]!.tied).toBe(true)
    }
    expect(await verify(challenge(), { version: 1, parent, links: [link0, link1, link2] }, a2, options)).toEqual({ ok: false, reason: 'agent_power_escalation' })

    // Cross-rp, cross-place, cross-audience, and cross-nonce replay of an AgentSignInAssertion
    const chOrig = challenge()
    const signed = signAgentSignIn({ challenge: chOrig, chain: { version: 1, parent, links: [link0] }, agentKey: a0 })
    const chOtherRp = createSignInChallenge({ rp: 'https://other.test', place: PLACE, rollLogId: 'roll', trustedRollSignerPublicKeyHex: 'ab'.repeat(32), nowMs: now })
    expect(await verifySignInWithHome(chOtherRp, signed, { ...options, expectedRp: 'https://other.test' })).toEqual({ ok: false, reason: 'nonce_mismatch' })
    expect(await verifySignInWithHome({ ...chOtherRp, nonce: chOrig.nonce }, signed, { ...options, expectedRp: 'https://other.test' })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome({ ...chOtherRp, nonce: chOrig.nonce }, { ...signed, rp: 'https://other.test' }, { ...options, expectedRp: 'https://other.test' })).toEqual({ ok: false, reason: 'invalid_agent_signature' })
    expect(await verifySignInWithHome({ ...chOrig, place: 'space/x/sub' }, signed, options)).toEqual({ ok: false, reason: 'invalid_agent_signature' })
    expect(await verifySignInWithHome(challenge(), signed, options)).toEqual({ ok: false, reason: 'nonce_mismatch' })

    const namedParent: NamedStandingParent = { kind: 'named', rollLogId: 'roll', accountId: ALICE, devicePublicKeyHex: hex(issuer) }
    const namedLink = signAgentPowerLink({ issuerKey: issuer, parent: namedParent, agentPublicKey: a0.publicKey, label: 'n0', issuedAtMs: now - 1, powers: [lend(['read'], PLACE, { until: now + HOUR })] })
    const namedSigned = signAgentSignIn({ challenge: chOrig, chain: { version: 1, parent: namedParent, links: [namedLink] }, agentKey: a0 })
    const namedOpts: VerifySignInOptions = { ...options, verifyNamedDevice: () => ({ validUntilMs: now + DAY }) }
    expect(await verifySignInWithHome({ ...chOrig, audience: AUDIENCE_ADMITTED }, namedSigned, namedOpts)).toEqual({ ok: false, reason: 'invalid_agent_signature' })
  })

  it('carries Power.only narrowings across links, credentials, and named sign-ins without widening or stripping', async () => {
    const { now, issuer, parent, challenge, options } = setup()
    const a0 = key('NarrowA0'), a1 = key('NarrowA1'), a2 = key('NarrowA2')
    const docs: Narrowing = { of: 'path', any: ['docs'] }
    const docsHelp: Narrowing = { of: 'path', any: ['docs', 'help'] }
    const docsSecret: Narrowing = { of: 'path', any: ['docs', 'secret'] }
    const blog: Narrowing = { of: 'path', any: ['blog'] }
    const hostA: Narrowing = { of: 'host', any: ['a.example'] }

    // 1. Refusals first: plain `can`/`via`/`until`/`words` count NOTHING narrowed (including narrowed `write`), and stripping `only` breaks signatures
    const link0 = signAgentPowerLink({
      issuerKey: issuer,
      parent,
      agentPublicKey: a0.publicKey,
      label: 'narrow-0',
      issuedAtMs: now - 3,
      powers: [lend(['write', 'wiki.edit'], PLACE, { until: now + HOUR, only: [docsHelp] })],
    })
    const id0 = linkPowerIdHex(link0, parent)
    const ch = challenge()
    const signed0 = signAgentSignIn({ challenge: ch, chain: { version: 1, parent, links: [link0] }, agentKey: a0 })

    // Stripping `only` off a signed link in transit breaks its ML-DSA-65 signature
    const strippedPower: Power = lend(['write', 'wiki.edit'], PLACE, { until: now + HOUR })
    const strippedChain: StandingAgentChain = { version: 1, parent, links: [{ ...link0, powers: [strippedPower] }] }
    expect(await verifySignInWithHome(ch, { ...signed0, chain: strippedChain }, options)).toEqual({ ok: false, reason: 'agent_delegation_invalid' })

    // Valid narrowed link0 verifies at PLACE (`hasAnyAt`), refuses plain `can` (including `write`), and exposes exact `rights.wasm` lines via `only`
    const res0 = await verifySignInWithHome(ch, signed0, options)
    expect(res0.ok).toBe(true)
    if (res0.ok) {
      expect(res0.identity.rights.can('write', PLACE, now)).toBe(false)
      expect(res0.identity.rights.can('wiki.edit', PLACE, now)).toBe(false)
      expect(res0.identity.rights.until('write', PLACE)).toBe(NOT_HELD)
      expect(res0.identity.rights.via('wiki.edit', PLACE, now)).toEqual([])
      expect(res0.identity.rights.words(PLACE, now)).toEqual([])
      expect(res0.identity.rights.only('wiki.edit', PLACE, now, [])).toEqual([])
      expect(res0.identity.rights.only('wiki.edit', PLACE, now, ['host'])).toEqual([])
      expect(res0.identity.rights.only('wiki.edit', PLACE, now, ['path'])).toEqual([[docsHelp]])
      expect(isMeant(res0.identity.rights.only('wiki.edit', PLACE, now, ['path']), { path: 'docs' })).toBe(true)
      expect(isMeant(res0.identity.rights.only('wiki.edit', PLACE, now, ['path']), { path: 'secret' })).toBe(false)
      expect(res0.identity.membershipValidUntilMs).toBe(now + HOUR)
    }

    // 2. Child dropping `only` or claiming wider/disjoint `only` NEVER widens across any number of links
    const link1DropsOnly = signAgentPowerLink({
      issuerKey: a0,
      parent: { powerIdHex: id0 },
      agentPublicKey: a1.publicKey,
      label: 'drop-only',
      issuedAtMs: now - 2,
      powers: [lend(['wiki.edit'], PLACE, { until: now + DAY })],
    })
    const id1Drops = linkPowerIdHex(link1DropsOnly, id0)
    const link2Widens = signAgentPowerLink({
      issuerKey: a1,
      parent: { powerIdHex: id1Drops },
      agentPublicKey: a2.publicKey,
      label: 'widen-only',
      issuedAtMs: now - 1,
      powers: [lend(['wiki.edit'], PLACE, { until: now + DAY, only: [hostA, docsSecret] })],
    })
    const resDeep = await verify(ch, { version: 1, parent, links: [link0, link1DropsOnly, link2Widens] }, a2, options)
    expect(resDeep.ok).toBe(true)
    if (resDeep.ok) {
      expect(resDeep.identity.rights.can('wiki.edit', PLACE, now)).toBe(false)
      expect(resDeep.identity.rights.only('wiki.edit', PLACE, now, ['path'])).toEqual([])
      const deepLines = resDeep.identity.rights.only('wiki.edit', PLACE, now, ['host', 'path'])
      expect(deepLines).toEqual([[hostA, docsHelp, docsSecret]])
      expect(isMeant(deepLines, { host: 'a.example', path: 'docs' })).toBe(true)
      expect(isMeant(deepLines, { host: 'a.example', path: 'secret' })).toBe(false)
      expect(isMeant(deepLines, { host: 'a.example', path: 'help' })).toBe(false)
      expect(isMeant(deepLines, { host: 'b.example', path: 'docs' })).toBe(false)
      expect(resDeep.identity.membershipValidUntilMs).toBe(now + HOUR)
    }

    // Disjoint narrowing leaves nothing meant
    const link1Disjoint = signAgentPowerLink({
      issuerKey: a0,
      parent: { powerIdHex: id0 },
      agentPublicKey: a1.publicKey,
      label: 'disjoint',
      issuedAtMs: now - 2,
      powers: [lend(['wiki.edit'], PLACE, { until: now + HOUR, only: [blog] })],
    })
    const resDisjoint = await verify(ch, { version: 1, parent, links: [link0, link1Disjoint] }, a1, options)
    expect(resDisjoint.ok).toBe(true)
    if (resDisjoint.ok) {
      const lines = resDisjoint.identity.rights.only('wiki.edit', PLACE, now, ['path'])
      expect(isMeant(lines, { path: 'docs' })).toBe(false)
      expect(isMeant(lines, { path: 'blog' })).toBe(false)
    }

    // 3. Narrowed NamedSignInAssertion, NamedStandingParent (`verifyNamedDevice.powers`), and ZkPseudonymStandingParent cannot be stripped or widened
    const roll = MembershipRoll.create('roll-adversarial-only')
    const laptop = createDeviceIdentity('Laptop')
    const aliceSalt = new Uint8Array(32).fill(9)
    const alice = HomeIdentity.create({ homeLogId: 'home', accountId: ALICE, rollLogId: roll.rollLogId, seat: 0, primaryDevice: laptop, atMs: now })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(ALICE, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: ALICE, subjectSalt: aliceSalt })!
    const chRoll = createSignInChallenge({ rp: RP, place: PLACE, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })

    // Direct NamedSignInAssertion with narrowed `wiki.edit` + plain `write`: stripping `only` breaks device signature
    const namedNarrowPowers: readonly Power[] = [give(['write'], PLACE), give(['wiki.edit'], PLACE, { only: [docs] })]
    const namedSigned = signNamedSignIn({
      challenge: chRoll,
      accountId: ALICE,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      powers: namedNarrowPowers,
    })
    expect(await verifySignInWithHome(chRoll, { ...namedSigned, powers: [give(['write'], PLACE), give(['wiki.edit'], PLACE)] }, { nowMs: now, expectedRp: RP })).toEqual({ ok: false, reason: 'invalid_device_signature' })
    const namedRes = await verifySignInWithHome(chRoll, namedSigned, { nowMs: now, expectedRp: RP })
    expect(namedRes.ok).toBe(true)
    if (namedRes.ok) {
      expect(namedRes.identity.rights.can('write', PLACE, now)).toBe(true)
      expect(namedRes.identity.rights.can('wiki.edit', PLACE, now)).toBe(false)
      expect(namedRes.identity.rights.only('write', PLACE, now, [])).toEqual([[]])
      expect(namedRes.identity.rights.only('wiki.edit', PLACE, now, ['path'])).toEqual([[docs]])
    }

    // NamedStandingParent with narrowed `verifyNamedDevice.powers` forces narrowing onto un-narrowed child link0
    const namedParent: NamedStandingParent = { kind: 'named', rollLogId: roll.rollLogId, accountId: ALICE, devicePublicKeyHex: hex(laptop.homeSigning) }
    const namedChild = signAgentPowerLink({ issuerKey: laptop.homeSigning, parent: namedParent, agentPublicKey: a0.publicKey, label: 'c', issuedAtMs: now - 1, powers: [lend(['wiki.edit'], PLACE, { until: now + HOUR })] })
    const namedAgentRes = await verify(chRoll, { version: 1, parent: namedParent, links: [namedChild] }, a0, {
      nowMs: now,
      expectedRp: RP,
      isRevoked: () => false,
      verifyNamedDevice: () => ({ validUntilMs: now + DAY, powers: [give(['wiki.edit'], PLACE, { only: [docs] })] }),
    })
    expect(namedAgentRes.ok).toBe(true)
    if (namedAgentRes.ok) {
      expect(namedAgentRes.identity.rights.can('wiki.edit', PLACE, now)).toBe(false)
      expect(namedAgentRes.identity.rights.only('wiki.edit', PLACE, now, ['path'])).toEqual([[docs]])
    }

    // ZK Facet Credential minted with `only` binds `only` into `powersHash` and carries through `ZkPseudonymStandingParent`
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon-only', label: 'AnonOnly', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon-only', role: 'prover', powers: [give(['wiki.edit'], '/', { only: [docs] })], atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season: '2027-W01' })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array([0xab]), checkRaw: () => true, memoryBytes: () => 0 }
    const zkCred = await alice.home.mintZkFacetCredential({
      facetId: 'anon-only',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: PLACE,
      season: '2027-W01',
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    // Stripping `only` off the ZK credential fails `powers_hash_mismatch`
    const zkDirect = signZkPseudonymSignIn({ challenge: chRoll, credential: zkCred, deviceFacetKey: facetKey })
    expect(await verifySignInWithHome(chRoll, { ...zkDirect, credential: { ...zkCred, powers: [give(['wiki.edit'], PLACE)] } }, { nowMs: now, expectedRp: RP, runtime })).toEqual({ ok: false, reason: 'powers_hash_mismatch' })

    // ZkPseudonymStandingParent preserves credential's `only` even when link0 omits `only`
    const zkParent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: zkCred }
    const zkLink0 = signAgentPowerLink({ issuerKey: facetKey, parent: zkParent, agentPublicKey: a1.publicKey, label: 'zk-a', issuedAtMs: now, powers: [lend(['wiki.edit'], PLACE, { until: now + HOUR })] })
    const zkAgentRes = await verify(chRoll, { version: 1, parent: zkParent, links: [zkLink0] }, a1, { nowMs: now, expectedRp: RP, runtime, isRevoked: () => false })
    expect(zkAgentRes.ok).toBe(true)
    if (zkAgentRes.ok) {
      expect(zkAgentRes.identity.rights.can('wiki.edit', PLACE, now)).toBe(false)
      expect(zkAgentRes.identity.rights.only('wiki.edit', PLACE, now, ['path'])).toEqual([[docs]])
      expect(isMeant(zkAgentRes.identity.rights.only('wiki.edit', PLACE, now, ['path']), { path: 'docs' })).toBe(true)
      expect(isMeant(zkAgentRes.identity.rights.only('wiki.edit', PLACE, now, ['path']), { path: 'blog' })).toBe(false)
    }

    roll.release()
  })
})

