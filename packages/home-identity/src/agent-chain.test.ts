import { describe, expect, it } from 'vitest'
import {
  activeKeyOfLink,
  appendAgentRekey,
  AUDIENCE_CURRENT_MEMBER,
  bytesToHex,
  chainPowerIds,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  deriveFacetDeviceKey,
  evaluateStandingAgentChain,
  GUEST,
  hexToBytes,
  HomeIdentity,
  isMeant,
  linkPowerIdHex,
  MAX_LOANS,
  MembershipRoll,
  powerIdToUuid,
  rollSubjectCommitment,
  signAgentPowerLink,
  signAgentRekey,
  signAgentSignIn,
  signPowerRevocation,
  verifyAgentRekey,
  verifyPowerRevocation,
  verifySignInWithHome,
  type DeclaredWords,
  type NamedDeviceCheck,
  type NamedStandingParent,
  type Narrowing,
  type Power,
  type RevocationQuery,
  type SignedAgentPowerLink,
  type SignedPowerRevocation,
  type StandingAgentChain,
  type VouchedStandingParent,
  type ZkPseudonymStandingParent,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const RP = 'https://namlu.test'

const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)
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
  'push.publish': { label: 'Publish Push' },
  'profile.manage': { label: 'Manage profile' },
}

describe('StandingAgentChain over @chronolog/authority (rights.wasm)', () => {
  it('verifies offline NamedStandingParent via live verifyNamedDevice and fails closed when omitted or revoked', async () => {
    const t0 = Date.now() - 40 * DAY
    const now = t0 + 40 * DAY // Human laptop has been offline for 40 days!
    const roll = MembershipRoll.create('roll-standing-named')
    const laptop = createDeviceIdentity('OfflineLaptop')
    const agent = createDeviceIdentity('WorkspaceAgent')
    const helper = createDeviceIdentity('HelperAgent')
    const aliceId = '11111111-1111-4111-8111-111111111111'

    const parent: NamedStandingParent = {
      kind: 'named',
      rollLogId: roll.rollLogId,
      accountId: aliceId,
      devicePublicKeyHex: bytesToHex(laptop.homeSigning.publicKey),
    }

    // Link 0 signed 40 days ago, standing (`until` omitted), multi-place (`space/*` + `catalog`)
    const link0 = signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agent.homeSigning.publicKey,
      label: 'Workspace Agent',
      powers: [
        lend(['space.select', 'space.insert', 'space.manage'], 'space/*'),
        lend(['catalog.publish'], 'catalog'),
      ],
      issuedAtMs: t0,
    })
    const powerId0 = linkPowerIdHex(link0, parent)
    const link1 = signAgentPowerLink({
      issuerKey: agent.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: helper.homeSigning.publicKey,
      label: 'Read Helper',
      powers: [lend(['space.select'], 'space/abc')],
      issuedAtMs: t0 + HOUR,
    })

    const chain0: StandingAgentChain = { version: 1, parent, links: [link0] }
    const chain1: StandingAgentChain = { version: 1, parent, links: [link0, link1] }

    const standingChallenge = createSignInChallenge({
      rp: RP,
      place: RP,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      maxAgentDelegationMs: null,
      nowMs: now,
    })

    const checks: NamedDeviceCheck[] = []
    let deviceLive = true
    const verifyNamedDevice = (check: NamedDeviceCheck) => {
      checks.push(check)
      return deviceLive
        ? { validUntilMs: now + 30 * DAY, seat: 0, rollEpoch: 5, rollRootHex: 'ab'.repeat(32) }
        : null
    }
    const isRevoked = () => false

    // 1. Fail-closed: omitting verifyNamedDevice refuses NamedStandingParent!
    const noVerifier = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: chain0, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, isRevoked },
    )
    expect(noVerifier).toEqual({ ok: false, reason: 'named_device_verifier_required' })

    // 2. Fail-closed: standing (`until` omitted) chain refused when `isRevoked` is omitted OR `maxAgentDelegationMs !== null`!
    const noRevCheck = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: chain0, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice },
    )
    expect(noRevCheck).toEqual({ ok: false, reason: 'standing_chain_requires_revocation_check' })

    const boundedChallenge = createSignInChallenge({
      rp: RP,
      place: RP,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now, // default 31-day cap, standing not allowed
    })
    const standingRefused = await verifySignInWithHome(
      boundedChallenge,
      signAgentSignIn({ challenge: boundedChallenge, chain: chain0, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(standingRefused).toEqual({ ok: false, reason: 'agent_delegation_standing_not_allowed' })

    // 3. Offline human succeeds with zero per-challenge human signature!
    const okAgent = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: chain0, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(okAgent.ok).toBe(true)
    if (!okAgent.ok) throw new Error('expected ok')
    expect(okAgent.identity.authMode).toBe('agent')
    expect(okAgent.identity.actorKind).toBe('agent')
    expect(okAgent.identity.subjectId).toBe(link0.agentAccountId)
    expect(okAgent.identity.responsibleId).toBe(aliceId)
    expect(okAgent.identity.responsibleAuthMode).toBe('named')
    expect(okAgent.identity.powerIdHex).toBe(powerId0)
    expect(okAgent.identity.powerUuid).toBe(powerIdToUuid(powerId0))
    expect(okAgent.identity.ancestorPowerIds).toEqual([powerId0])
    expect(okAgent.identity.ancestorKeyIds).toEqual([laptop.homeSigning.keyIdHex, agent.homeSigning.keyIdHex])
    expect(okAgent.identity.rights.can('space.select', 'space/abc', now)).toBe(true)
    expect(okAgent.identity.rights.can('catalog.publish', 'catalog', now)).toBe(true)
    expect(okAgent.identity.rights.can('namlu.privileged', '/', now)).toBe(false)
    expect(checks.at(-1)).toEqual({
      rollLogId: roll.rollLogId,
      accountId: aliceId,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      audience: AUDIENCE_CURRENT_MEMBER,
      atMs: now,
    })

    // 4. Helper (Link 1) verifies and cannot escalate to `catalog.publish` (`lend: 'once'`) or `space/other`
    const okHelper = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: chain1, agentKey: helper.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(okHelper.ok).toBe(true)
    if (okHelper.ok) {
      expect(okHelper.identity.spawnDepth).toBe(1)
      expect(okHelper.identity.ancestorPowerIds).toEqual(chainPowerIds(chain1))
      expect(okHelper.identity.rights.can('space.select', 'space/abc', now)).toBe(true)
      expect(okHelper.identity.rights.can('space.select', 'space/other', now)).toBe(false)
      expect(okHelper.identity.rights.can('catalog.publish', 'catalog', now)).toBe(false)
    }

    const illegalCatalogHelper = signAgentPowerLink({
      issuerKey: agent.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: helper.homeSigning.publicKey,
      label: 'Illegal Publisher',
      powers: [lend(['catalog.publish'], 'catalog')],
      issuedAtMs: t0 + HOUR,
    })
    const catalogHelperRes = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({
        challenge: standingChallenge,
        chain: { version: 1, parent, links: [link0, illegalCatalogHelper] },
        agentKey: helper.homeSigning,
      }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(catalogHelperRes).toEqual({ ok: false, reason: 'agent_power_escalation' })

    // 5. Attempting `namlu.privileged` (`lend: 'never'`) on Link 0 is refused by rights.wasm!
    const privLink = signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agent.homeSigning.publicKey,
      label: 'Priv Escalator',
      powers: [lend(['namlu.privileged'], '/')],
      issuedAtMs: t0,
    })
    const privRes = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: { version: 1, parent, links: [privLink] }, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(privRes).toEqual({ ok: false, reason: 'agent_power_escalation' })

    // 6. Single-place challenge rejects agent with no rights at that place
    const wrongPlaceCh = createSignInChallenge({
      rp: RP,
      place: 'space/other',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      maxAgentDelegationMs: null,
      nowMs: now,
    })
    const wrongPlaceRes = await verifySignInWithHome(
      wrongPlaceCh,
      signAgentSignIn({ challenge: wrongPlaceCh, chain: chain1, agentKey: helper.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(wrongPlaceRes).toEqual({ ok: false, reason: 'agent_no_rights_at_place' })

    // 7. Removing device from live Roll immediately blocks agent even though Link 0 is valid!
    deviceLive = false
    const removedRes = await verifySignInWithHome(
      standingChallenge,
      signAgentSignIn({ challenge: standingChallenge, chain: chain0, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice, isRevoked },
    )
    expect(removedRes).toEqual({ ok: false, reason: 'named_device_not_valid' })

    // 8. Link 0 signature can NEVER be replayed as a human NamedSignInAssertion (distinct signing domains)
    const linkAsNamed = await verifySignInWithHome(
      standingChallenge,
      {
        kind: 'named',
        protocol: standingChallenge.protocol,
        rp: RP,
        challengeNonce: standingChallenge.nonce,
        place: standingChallenge.place,
        audience: standingChallenge.audience,
        accountId: aliceId,
        handle: null,
        rollPoint: roll.latestPoint,
        seatProof: { seat: 0, cohort: 1, untilMinute: 1, slotsHex: '00', proofHex: '00', accountId: aliceId, subjectSaltHex: '00'.repeat(32) },
        devicePublicKeyHex: parent.devicePublicKeyHex,
        deviceKeyIdHex: laptop.homeSigning.keyIdHex,
        powers: [give(['*'], '/')],
        signatureHex: link0.signatureHex,
      },
      { nowMs: now, expectedRp: RP },
    )
    expect(linkAsNamed.ok).toBe(false)

    roll.release()
  })

  it('confines ZkPseudonymStandingParent to its Space and refuses space/*, another Space, catalog, push, and profile', async () => {
    const now = Date.now()
    const placeA = 'space/aaa'
    const placeB = 'space/bbb'
    const season = '2027-W01'
    const roll = MembershipRoll.create('roll-standing-zk')
    const laptop = createDeviceIdentity('Laptop')
    const agent = createDeviceIdentity('AnonAgent')
    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: '22222222-2222-4222-8222-222222222222',
      rollLogId: roll.rollLogId,
      seat: 0,
      primaryDevice: laptop,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, salt(1)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({
      deviceId: laptop.deviceId,
      facetId: 'anon',
      role: 'prover',
      powers: [give(['space.select', 'space.insert', 'cas.read'], placeA)],
      atMs: now,
    })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: placeA, season })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
    const cred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place: placeA,
      season,
      seasonEndMs: now + 14 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const parent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: cred }
    const chA = createSignInChallenge({
      rp: RP,
      place: placeA,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    // Valid confined agent at space/aaa succeeds!
    const goodLink = signAgentPowerLink({
      issuerKey: facetKey,
      parent,
      agentPublicKey: agent.homeSigning.publicKey,
      label: 'Confined Agent',
      powers: [lend(['space.select', 'cas.read'], placeA, { until: now + HOUR })],
      issuedAtMs: now,
    })
    const goodRes = await verifySignInWithHome(
      chA,
      signAgentSignIn({ challenge: chA, chain: { version: 1, parent, links: [goodLink] }, agentKey: agent.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, runtime },
    )
    expect(goodRes.ok).toBe(true)
    if (goodRes.ok) {
      expect(goodRes.identity.responsibleId).toBe(cred.pseudonymUuid)
      expect(goodRes.identity.responsibleAuthMode).toBe('zk_pseudonym')
      expect(goodRes.identity.markHex).toBe(cred.markHex)
      expect(goodRes.identity.rights.can('space.select', placeA, now)).toBe(true)
      expect(goodRes.identity.rights.can('cas.read', `${placeA}/cas/item`, now)).toBe(true)
    }

    // Refused escapes: space/*, another Space, catalog, push, profile!
    for (const badPowers of [
      [lend(['space.select'], 'space/*', { until: now + HOUR })],
      [lend(['space.select'], placeB, { until: now + HOUR })],
      [lend(['catalog.publish'], 'catalog', { until: now + HOUR })],
      [lend(['push.publish'], `${placeA}/push/t1`, { until: now + HOUR })],
      [lend(['profile.manage'], 'profile', { until: now + HOUR })],
    ]) {
      const badLink = signAgentPowerLink({
        issuerKey: facetKey,
        parent,
        agentPublicKey: agent.homeSigning.publicKey,
        label: 'Escaping Agent',
        powers: badPowers,
        issuedAtMs: now,
      })
      const res = await verifySignInWithHome(
        chA,
        signAgentSignIn({ challenge: chA, chain: { version: 1, parent, links: [badLink] }, agentKey: agent.homeSigning }),
        { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, runtime },
      )
      expect(res).toEqual({ ok: false, reason: 'agent_power_escalation' })
    }

    // Presenting the space/aaa ZK chain to a space/bbb or RP-origin challenge is also refused!
    for (const otherPlace of [placeB, RP, 'catalog']) {
      const otherCh = createSignInChallenge({
        rp: RP,
        place: otherPlace,
        audience: AUDIENCE_CURRENT_MEMBER,
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        nowMs: now,
      })
      const res = await verifySignInWithHome(
        otherCh,
        signAgentSignIn({ challenge: otherCh, chain: { version: 1, parent, links: [goodLink] }, agentKey: agent.homeSigning }),
        { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, runtime },
      )
      expect(res).toEqual({ ok: false, reason: 'place_mismatch' })
    }

    roll.release()
  })

  it('supports SignedAgentRekey preserving agentAccountId and helpers while refusing key reuse, wrong signer, fork, and missing acceptSignatureHex', async () => {
    const now = Date.now()
    const roll = MembershipRoll.create('roll-rekey')
    const vouch = createDeviceIdentity('NamluVouch')
    const agentK0 = createDeviceIdentity('AgentK0')
    const agentK1 = createDeviceIdentity('AgentK1')
    const agentK2 = createDeviceIdentity('AgentK2')
    const evilKey = createDeviceIdentity('EvilFork')
    const helperKey = createDeviceIdentity('Helper')
    const aliceId = '33333333-3333-4333-8333-333333333333'

    const parent: VouchedStandingParent = {
      kind: 'vouched',
      issuerPublicKeyHex: bytesToHex(vouch.homeSigning.publicKey),
      accountId: aliceId,
      issuedAtMs: now - 2 * HOUR,
    }
    const link0 = signAgentPowerLink({
      issuerKey: vouch.homeSigning,
      parent,
      agentAccountId: 'job-stable-uuid-1',
      agentPublicKey: agentK0.homeSigning.publicKey,
      label: 'Job Agent',
      powers: [lend(['space.select', 'space.insert'], 'space/s1')],
      issuedAtMs: now - 2 * HOUR,
    })
    const powerId0 = linkPowerIdHex(link0, parent)
    // Helper spawned by K0 BEFORE K0 rekeys to K1
    const link1 = signAgentPowerLink({
      issuerKey: agentK0.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: helperKey.homeSigning.publicKey,
      label: 'Pre-Rekey Helper',
      powers: [lend(['space.select'], 'space/s1')],
      issuedAtMs: now - HOUR,
    })

    // Self-rekey K0 -> K1
    const rekey01 = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: agentK0.homeSigning,
      toKey: agentK1.homeSigning,
      keeps: [linkPowerIdHex(link1, powerId0)],
      rotatedAtMs: now - 30 * 60_000,
    })
    expect(verifyAgentRekey(rekey01, now)).toBe(true)
    // Tampered / missing acceptSignatureHex or wrong signer fails
    expect(verifyAgentRekey({ ...rekey01, acceptSignatureHex: '' }, now)).toBe(false)
    expect(verifyAgentRekey({ ...rekey01, signatureHex: rekey01.acceptSignatureHex }, now)).toBe(false)
    const wrongFromRekey = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: evilKey.homeSigning,
      toKey: agentK1.homeSigning,
      keeps: [],
      rotatedAtMs: now - 30 * 60_000,
    })

    const baseChain: StandingAgentChain = { version: 1, parent, links: [link0, link1] }
    expect(() => appendAgentRekey(baseChain, wrongFromRekey, 0)).toThrow(/AGENT_REKEY/)

    const rekeyedChain = appendAgentRekey(baseChain, rekey01, 0)
    const rekeyedAgentOnly: StandingAgentChain = { version: 1, parent, links: [rekeyedChain.links[0]!] }
    expect(activeKeyOfLink(rekeyedChain.links[0]!).keyIdHex).toBe(agentK1.homeSigning.keyIdHex)
    // powerIdHex stays identical across rekeys!
    expect(chainPowerIds(rekeyedChain)).toEqual(chainPowerIds(baseChain))

    // Key reuse (K1 -> K0) is refused both by appendAgentRekey and verifySignInWithHome!
    const reuseRekey = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: agentK1.homeSigning,
      toKey: agentK0.homeSigning,
      keeps: [],
      rotatedAtMs: now - 10 * 60_000,
    })
    expect(() => appendAgentRekey(rekeyedAgentOnly, reuseRekey, 0)).toThrow(/cannot reuse a prior key/)

    // Stateful server rekey table (simulating Namlu `identity.agent_rekeys`):
    const appliedRekeys = new Map<string, string>([[agentK0.homeSigning.keyIdHex, agentK1.homeSigning.keyIdHex]])
    const isRevoked = (q: RevocationQuery): boolean => {
      if (q.targetKind !== 'key') return false
      const recordedNext = appliedRekeys.get(q.targetIdHex)
      if (recordedNext === undefined) return false
      // Old key used directly (stripped rekey) OR forked to a different key -> REFUSED!
      return q.role !== 'superseded_rekey' || q.rekeyToKeyIdHex !== recordedNext
    }

    const ch = createSignInChallenge({
      rp: RP,
      place: 'space/s1',
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      maxAgentDelegationMs: null,
      nowMs: now,
    })
    const opts = {
      nowMs: now,
      expectedRp: RP,
      trustedVouchIssuers: [vouch.homeSigning.keyIdHex],
      declaredWords: NAMLU_WORDS,
      isRevoked,
    }

    // 1. Agent signs in with new key K1 -> succeeds and preserves exact `agentAccountId`!
    const k1Res = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: rekeyedAgentOnly, agentKey: agentK1.homeSigning }),
      opts,
    )
    expect(k1Res.ok).toBe(true)
    if (k1Res.ok) {
      expect(k1Res.identity.subjectId).toBe('job-stable-uuid-1')
      expect(k1Res.identity.agentKeyIdHex).toBe(agentK1.homeSigning.keyIdHex)
      expect(k1Res.identity.powerIdHex).toBe(powerId0)
    }

    // 2. Pre-rekey helper (issued by K0 before rotatedAtMs) SURVIVES rekey seamlessly!
    const helperRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: rekeyedChain, agentKey: helperKey.homeSigning }),
      opts,
    )
    expect(helperRes.ok).toBe(true)
    if (helperRes.ok) {
      expect(helperRes.identity.spawnDepth).toBe(1)
      expect(helperRes.identity.rights.can('space.select', 'space/s1', now)).toBe(true)
    }

    // 3. Old key K0 trying to sign in with stripped chain (without rekey01) is REFUSED!
    const strippedChain: StandingAgentChain = { version: 1, parent, links: [link0] }
    const oldKeyRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: strippedChain, agentKey: agentK0.homeSigning }),
      opts,
    )
    expect(oldKeyRes).toEqual({ ok: false, reason: 'agent_revoked' })

    // 4. Fork attempt K0 -> evilKey is REFUSED!
    const forkRekey = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: agentK0.homeSigning,
      toKey: evilKey.homeSigning,
      keeps: [],
      rotatedAtMs: now - 20 * 60_000,
    })
    const forkedChain = appendAgentRekey(strippedChain, forkRekey, 0)
    const forkRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: forkedChain, agentKey: evilKey.homeSigning }),
      opts,
    )
    expect(forkRes).toEqual({ ok: false, reason: 'agent_revoked' })

    // 5. Key reuse cycle (K0 -> K1 -> K0) forced on wire is REFUSED!
    const cyclicChain: StandingAgentChain = {
      version: 1,
      parent,
      links: [{ ...rekeyedChain.links[0]!, rekeys: [rekey01, reuseRekey] }],
    }
    const cyclicRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: cyclicChain, agentKey: agentK0.homeSigning }),
      opts,
    )
    expect(cyclicRes).toEqual({ ok: false, reason: 'agent_rekey_key_reused' })

    // 6. K0 attempting to issue a NEW helper AFTER rotatedAtMs is REFUSED!
    const postRekeyBadHelper = signAgentPowerLink({
      issuerKey: agentK0.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: agentK2.homeSigning.publicKey,
      label: 'Post-Rekey Illegal Helper',
      powers: [lend(['space.select'], 'space/s1')],
      issuedAtMs: now - 5 * 60_000, // AFTER rekey01.rotatedAtMs!
    })
    const badWindowRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({
        challenge: ch,
        chain: { version: 1, parent, links: [rekeyedChain.links[0]!, postRekeyBadHelper] },
        agentKey: agentK2.homeSigning,
      }),
      opts,
    )
    expect(badWindowRes).toEqual({ ok: false, reason: 'agent_issuer_key_window_invalid' })

    // 7. Vouched parent accountId tampering (bob -> alice) is REFUSED by parent binding in Link 0!
    const tamperedVouch: StandingAgentChain = {
      version: 1,
      parent: { ...parent, accountId: '44444444-4444-4444-8444-444444444444' },
      links: [rekeyedChain.links[0]!],
    }
    const tamperedRes = await verifySignInWithHome(
      ch,
      {
        kind: 'agent',
        protocol: ch.protocol,
        rp: ch.rp,
        challengeNonce: ch.nonce,
        chain: tamperedVouch,
        agentPublicKeyHex: bytesToHex(agentK1.homeSigning.publicKey),
        signatureHex: signAgentSignIn({ challenge: ch, chain: rekeyedAgentOnly, agentKey: agentK1.homeSigning }).signatureHex,
      },
      opts,
    )
    expect(tamperedRes).toEqual({ ok: false, reason: 'agent_delegation_invalid' })

    // 8. Untrusted vouch issuer is REFUSED!
    const untrustedRes = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: rekeyedAgentOnly, agentKey: agentK1.homeSigning }),
      { ...opts, trustedVouchIssuers: [] },
    )
    expect(untrustedRes).toEqual({ ok: false, reason: 'untrusted_vouch_issuer' })

    roll.release()
  })

  it('enforces SignedPowerRevocation (ancestor & self allowed, sibling/helper/stranger refused), made_by cutoffs, Power.only narrowing, and Power.modes refusal', async () => {
    const now = Date.now()
    const roll = MembershipRoll.create('roll-revoke')
    const laptop = createDeviceIdentity('Laptop')
    const agentA = createDeviceIdentity('AgentA')
    const siblingB = createDeviceIdentity('SiblingB')
    const helper = createDeviceIdentity('Helper')
    const stranger = createDeviceIdentity('Stranger')
    const aliceId = '55555555-5555-4555-8555-555555555555'

    const parent: NamedStandingParent = {
      kind: 'named',
      rollLogId: roll.rollLogId,
      accountId: aliceId,
      devicePublicKeyHex: bytesToHex(laptop.homeSigning.publicKey),
    }
    const linkA = signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agentA.homeSigning.publicKey,
      label: 'Agent A',
      powers: [lend(['space.select', 'space.insert'], 'space/s1')],
      issuedAtMs: now - HOUR,
    })
    const powerIdA = linkPowerIdHex(linkA, parent)
    const linkHelper = signAgentPowerLink({
      issuerKey: agentA.homeSigning,
      parent: { powerIdHex: powerIdA },
      agentPublicKey: helper.homeSigning.publicKey,
      label: 'Helper',
      powers: [lend(['space.select'], 'space/s1')],
      issuedAtMs: now - 30 * 60_000,
    })
    const powerIdHelper = linkPowerIdHex(linkHelper, powerIdA)
    const chain: StandingAgentChain = { version: 1, parent, links: [linkA, linkHelper] }

    const kept: SignedPowerRevocation[] = []
    let madeBySinceMs: number | null = null
    const isRevoked = (q: RevocationQuery): boolean => {
      if (q.targetKind === 'made_by') {
        return madeBySinceMs !== null && q.responsibleId === aliceId && q.issuedAtMs >= madeBySinceMs
      }
      return kept.some(r =>
        r.targetKind === q.targetKind
        && r.targetIdHex === q.targetIdHex
        && verifyPowerRevocation(r, { endedBy: q.endedBy }).ok,
      )
    }

    const ch = createSignInChallenge({
      rp: RP,
      place: 'space/s1',
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      maxAgentDelegationMs: null,
      nowMs: now,
    })
    const run = (c: StandingAgentChain, key = helper.homeSigning) => verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: c, agentKey: key }),
      {
        nowMs: now,
        expectedRp: RP,
        declaredWords: NAMLU_WORDS,
        verifyNamedDevice: () => ({ validUntilMs: now + 30 * DAY }),
        isRevoked,
      },
    )

    expect((await run(chain)).ok).toBe(true)

    // Sibling, stranger, and child helper CANNOT revoke Agent A's power!
    for (const unauthorized of [siblingB, stranger, helper]) {
      const rev = signPowerRevocation({ issuerKey: unauthorized.homeSigning, targetKind: 'power', targetIdHex: powerIdA, revokedAtMs: now })
      expect(verifyPowerRevocation(rev, { endedBy: [unauthorized.homeSigning.keyIdHex] }).ok).toBe(true)
      expect(verifyPowerRevocation(rev, { endedBy: [laptop.homeSigning.keyIdHex, agentA.homeSigning.keyIdHex] })).toEqual({
        ok: false,
        reason: 'unauthorized_revocation_issuer',
      })
      kept.push(rev)
    }
    expect((await run(chain)).ok).toBe(true)

    // Parent human revokes helper's power -> helper blocked, Agent A continues!
    const revHelperByHuman = signPowerRevocation({ issuerKey: laptop.homeSigning, targetKind: 'power', targetIdHex: powerIdHelper, revokedAtMs: now })
    kept.push(revHelperByHuman)
    expect(await run(chain)).toEqual({ ok: false, reason: 'agent_revoked' })
    expect((await run({ version: 1, parent, links: [linkA] }, agentA.homeSigning)).ok).toBe(true)

    // Agent A self-revokes its own power -> Agent A blocked!
    const revSelf = signPowerRevocation({ issuerKey: agentA.homeSigning, targetKind: 'power', targetIdHex: powerIdA, revokedAtMs: now })
    kept.push(revSelf)
    expect(await run({ version: 1, parent, links: [linkA] }, agentA.homeSigning)).toEqual({ ok: false, reason: 'agent_revoked' })

    // Clear power revocations and test `made_by` cutoff (signOutEverywhere(since))
    kept.length = 0
    madeBySinceMs = now - 45 * 60_000 // After linkA (-60m), before linkHelper (-30m)
    expect((await run({ version: 1, parent, links: [linkA] }, agentA.homeSigning)).ok).toBe(true)
    expect(await run(chain)).toEqual({ ok: false, reason: 'agent_revoked' })
    madeBySinceMs = now - 2 * HOUR // Before linkA too -> both blocked!
    expect(await run({ version: 1, parent, links: [linkA] }, agentA.homeSigning)).toEqual({ ok: false, reason: 'agent_revoked' })

    // Malformed `only` and `Power.modes` are refused by signAgentPowerLink, evaluateStandingAgentChain, and verifySignInWithHome
    const badOnlyPower = { ...lend(['space.select'], 'space/s1'), only: { tables: ['posts'] } } as unknown as Power
    const powerWithModes = { ...lend(['space.select'], 'space/s1'), modes: ['supervised'] } as unknown as Power
    expect(() => signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agentA.homeSigning.publicKey,
      label: 'Bad Only',
      powers: [badOnlyPower],
      issuedAtMs: now,
    })).toThrow(/AGENT_LINK.*only/u)
    expect(() => signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agentA.homeSigning.publicKey,
      label: 'Bad Modes',
      powers: [powerWithModes],
      issuedAtMs: now,
    })).toThrow(/AGENT_LINK.*modes/u)

    const wireWithBadOnly: StandingAgentChain = {
      version: 1,
      parent,
      links: [{ ...linkA, powers: [badOnlyPower] }],
    }
    const wireWithModes: StandingAgentChain = {
      version: 1,
      parent,
      links: [{ ...linkA, powers: [powerWithModes] }],
    }
    expect(() => evaluateStandingAgentChain(wireWithBadOnly, { rootPowers: DEFAULT_FACET_POWERS, declaredWords: NAMLU_WORDS })).toThrow(/CHAIN_POWER_INVALID.*only/u)
    expect(() => evaluateStandingAgentChain(wireWithModes, { rootPowers: DEFAULT_FACET_POWERS, declaredWords: NAMLU_WORDS })).toThrow(/CHAIN_POWER_INVALID.*modes/u)
    for (const badChain of [wireWithBadOnly, wireWithModes]) {
      const badRes = await verifySignInWithHome(
        ch,
        {
          kind: 'agent',
          protocol: ch.protocol,
          rp: ch.rp,
          challengeNonce: ch.nonce,
          chain: badChain,
          agentPublicKeyHex: bytesToHex(agentA.homeSigning.publicKey),
          signatureHex: '00'.repeat(3309),
        },
        {
          nowMs: now,
          expectedRp: RP,
          declaredWords: NAMLU_WORDS,
          verifyNamedDevice: () => ({ validUntilMs: now + 30 * DAY }),
          isRevoked: () => false,
        },
      )
      expect(badRes).toEqual({ ok: false, reason: 'invalid_power' })
    }

    // Valid `Power.only` carries through links without widening; plain `can` counts nothing narrowed; `write` must be held plain
    madeBySinceMs = null
    const tablesAB: Narrowing = { of: 'table', any: ['comments', 'posts'] }
    const tablePosts: Narrowing = { of: 'table', any: ['posts'] }
    const linkNarrow0 = signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent,
      agentPublicKey: agentA.homeSigning.publicKey,
      label: 'Narrow Agent',
      powers: [
        lend(['write'], 'space/s1'),
        lend(['space.select'], 'space/s1', { only: [tablesAB] }),
      ],
      issuedAtMs: now - HOUR,
    })
    const pidNarrow0 = linkPowerIdHex(linkNarrow0, parent)
    const linkNarrow1 = signAgentPowerLink({
      issuerKey: agentA.homeSigning,
      parent: { powerIdHex: pidNarrow0 },
      agentPublicKey: helper.homeSigning.publicKey,
      label: 'Narrow Helper',
      powers: [lend(['space.select'], 'space/s1', { only: [tablePosts] })],
      issuedAtMs: now - 30 * 60_000,
    })
    const narrowAgentRes = await run({ version: 1, parent, links: [linkNarrow0] }, agentA.homeSigning)
    expect(narrowAgentRes.ok).toBe(true)
    if (narrowAgentRes.ok) {
      expect(narrowAgentRes.identity.rights.can('write', 'space/s1', now)).toBe(true)
      expect(narrowAgentRes.identity.rights.only('write', 'space/s1', now, [])).toEqual([[]])
      expect(narrowAgentRes.identity.rights.can('space.select', 'space/s1', now)).toBe(false)
      expect(narrowAgentRes.identity.rights.only('space.select', 'space/s1', now, ['table'])).toEqual([[tablesAB]])
    }
    const narrowRes = await run({ version: 1, parent, links: [linkNarrow0, linkNarrow1] })
    expect(narrowRes.ok).toBe(true)
    if (narrowRes.ok) {
      expect(narrowRes.identity.rights.can('space.select', 'space/s1', now)).toBe(false)
      expect(narrowRes.identity.rights.can('write', 'space/s1', now)).toBe(false)
      expect(narrowRes.identity.rights.only('space.select', 'space/s1', now, [])).toEqual([])
      const lines = narrowRes.identity.rights.only('space.select', 'space/s1', now, ['table'])
      expect(lines).toEqual([[tablesAB, tablePosts]])
      expect(isMeant(lines, { table: 'posts' })).toBe(true)
      expect(isMeant(lines, { table: 'comments' })).toBe(false)
      expect(isMeant(lines, { table: 'users' })).toBe(false)
    }

    // Depth 9 (> MAX_LOANS = 8) chain is refused
    const devs = Array.from({ length: MAX_LOANS + 1 }, (_, i) => createDeviceIdentity(`Hop${i}`))
    const deepLinks: SignedAgentPowerLink[] = []
    let prevCtx: NamedStandingParent | { readonly powerIdHex: string } = parent
    let issuer = laptop.homeSigning
    for (let i = 0; i <= MAX_LOANS; i++) {
      const l = signAgentPowerLink({
        issuerKey: issuer,
        parent: prevCtx,
        agentPublicKey: devs[i]!.homeSigning.publicKey,
        label: `Hop ${i}`,
        powers: [lend(['space.select'], 'space/s1', { until: now + HOUR })],
        issuedAtMs: now,
      })
      const pid = linkPowerIdHex(l, 'kind' in prevCtx ? prevCtx : prevCtx.powerIdHex)
      deepLinks.push(l)
      prevCtx = { powerIdHex: pid }
      issuer = devs[i]!.homeSigning
    }
    const maxChain: StandingAgentChain = { version: 1, parent, links: deepLinks.slice(0, MAX_LOANS) }
    expect((await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: maxChain, agentKey: devs[MAX_LOANS - 1]!.homeSigning }),
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice: () => ({ validUntilMs: now + 30 * DAY }), isRevoked: () => false },
    )).ok).toBe(true)

    const tooDeepRes = await verifySignInWithHome(
      ch,
      {
        kind: 'agent',
        protocol: ch.protocol,
        rp: ch.rp,
        challengeNonce: ch.nonce,
        chain: { version: 1, parent, links: deepLinks },
        agentPublicKeyHex: bytesToHex(devs[MAX_LOANS]!.homeSigning.publicKey),
        signatureHex: '00'.repeat(3309),
      },
      { nowMs: now, expectedRp: RP, declaredWords: NAMLU_WORDS, verifyNamedDevice: () => ({ validUntilMs: now + 30 * DAY }), isRevoked: () => false },
    )
    expect(tooDeepRes).toEqual({ ok: false, reason: 'invalid_agent_chain_length' })

    roll.release()
  })
})
