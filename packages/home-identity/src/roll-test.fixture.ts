/**
 * Test-only Membership Roll log fixture for `@chronolog/home-identity` suites.
 *
 * Uses REAL Chronolog genesis (`genesisId`, `showGenesisPart`), REAL signer lists & signer-step
 * rotations (`firstSigners`, `askSigners`, `saySigners`, `walkSteps`), REAL ML-DSA-65 committee
 * root votes (`sealEntries`, `voteParts`, `wordValues`), and a REAL `@chronolog/state-tree` `Tree`
 * matching `DomainTree`'s exact `['topic', topic, ...]` + `['export', topic, 'seats']` layout.
 */
import {
  encodeUnnamed,
  endMinute,
  NO_END,
  startMinute,
  type UnnamedSeat,
} from '@chronolog/authority/seats'
import {
  askSigners,
  firstListsHash,
  firstSigners,
  listHashes,
  saySigners,
  signerList,
  USUAL_LIST,
  USUAL_WAIT_MS,
  type SignerChange,
  type SignerList,
  type SignersState,
} from '@chronolog/authority/signers'
import {
  bytesToHex,
  concatBytes,
  encodeCanonicalCbor,
  hexToBytes,
  KEY_SCHEME,
  principalIdSync,
  sha256Sync,
  utf8,
  type Path,
  type StepName,
} from '@chronolog/canonical'
import { memberCommitment, mldsa65PublicKeyFromSeedSync, vacantSeat } from '@chronolog/crypto'
import {
  entryId,
  entryRoot,
  GENESIS_PARTS,
  genesisId,
  sealEntries,
  showGenesisPart,
  showPart,
  voteParts,
  type EntryPart,
  type GenesisParts,
  type ShownRows,
  type SourceOf,
  type WholeKey,
} from '@chronolog/kernel'
import { seatRecords, showSeat, Tree } from '@chronolog/state-tree'
import { wordValues, type EarlyVote, type WordStart } from '@chronolog/state-tree/shown'
import type { LogSigners, ShownEntry, ShownStep } from '@chronolog/state-tree/signers'
import { extractRecordListWitness, type SeatsListWitness } from '@chronolog/state-tree/witnesses'
import {
  AUDIENCE_COHORTS,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
  AUDIENCES,
  DEFAULT_ROLL_DOMAIN,
  DEFAULT_ROLL_TOPIC,
  encodeLogRollHead,
  GRACE_WINDOW_MIN,
  memberCohortsList,
  memberUnnamedSeat,
  rollHandleCommitment,
  rollHeadRowPaths,
  rollNamedRightPaths,
  rollNonRevocationPath,
  rollSubjectCommitment,
  type LogRollAnchor,
  type LogRollHead,
  type LogRollNonRevocationProof,
  type NamedSeatBinding,
  type NamedSeatProofPayload,
  type PublicSeatEntry,
  type PublicSeatsBundle,
  type RollMemberRecord,
} from './index.js'

export interface TestRollSigner {
  readonly seed: Uint8Array
  readonly key: Uint8Array
  readonly by: Uint8Array
  readonly id: string
}

function makeSigner(seed: Uint8Array): TestRollSigner {
  const key = mldsa65PublicKeyFromSeedSync(seed)
  const by = principalIdSync(key)
  return { seed, key, by, id: bytesToHex(by) }
}

function deriveSeed(label: string): Uint8Array {
  return sha256Sync(utf8(`chronolog/roll-fixture/v1:${label}`))
}

function buildShownEntry(
  by: TestRollSigner,
  parts: readonly EntryPart[],
  opts: { readonly log: Uint8Array; readonly domain: string; readonly at: number; readonly only?: readonly number[] },
): ShownEntry {
  const head = { log: opts.log, domain: opts.domain, by: by.by, at: opts.at }
  const seed = sha256Sync(concatBytes(utf8('roll-entry-salt:'), opts.log, utf8(opts.domain), encodeCanonicalCbor([BigInt(opts.at), by.id])))
  const id = entryId(head, entryRoot(seed, parts))
  const [seal] = sealEntries([id], by.seed)
  const only = opts.only ?? parts.map((_, i) => i)
  return { head, parts: only.map(i => showPart(seed, parts, i)), seal: seal! }
}

function makeVote(
  by: TestRollSigner,
  opts: {
    readonly log: Uint8Array
    readonly domain: string
    readonly step: StepName
    readonly throughMs: number
    readonly authorityMs: number
    readonly root: Uint8Array
    readonly atMs?: number
  },
): ShownEntry {
  const parts: EntryPart[] = [
    ['request', 'r'],
    ...voteParts({
      under: opts.step,
      root: { through: opts.throughMs, authority: opts.authorityMs, root: opts.root },
    }),
  ]
  return buildShownEntry(by, parts, {
    log: opts.log,
    domain: `votes/${opts.domain}`,
    at: opts.atMs ?? opts.throughMs,
    only: [1, 2],
  })
}

function nextFactHash(rollLogId: string, epoch: number, detail: string): Uint8Array {
  return sha256Sync(concatBytes(utf8('chronolog/roll-fact/v1:'), utf8(rollLogId), encodeCanonicalCbor([BigInt(epoch), detail])))
}

interface PendingRot {
  readonly seat: number
  readonly kind: 'changing' | 'lasting'
  readonly rotationNonce: number
  readonly newChangingDigestHex: string
  readonly newLastingDigestHex: string | null
  readonly removeDeviceKeyIdHex: string | null
}

/**
 * Full-fidelity test harness simulating a Chronolog Roll log (`chronolog/roll` state tree +
 * 2-of-3 ML-DSA-65 committee signers + real signer-step rotations + attacker forgery controls).
 */
export class TestRollLog {
  readonly domain: string
  readonly topic: string
  readonly logBytes: Uint8Array
  readonly rollLogId: string
  readonly signerA: TestRollSigner
  readonly signerB: TestRollSigner
  readonly signerC: TestRollSigner
  readonly signerD: TestRollSigner
  readonly rogueSigner: TestRollSigner
  readonly passkey: TestRollSigner
  readonly code: TestRollSigner

  readonly #firstStart: WordStart
  readonly #initialSigners: LogSigners
  #currentSigners: LogSigners
  readonly #steps: ShownStep[] = []
  readonly #allKeys: TestRollSigner[]

  #epoch = 0
  #batchEpoch = 0
  #minRotationBatchEpoch = 0
  #placeMs = 0
  #nextBatchAtMs = 0
  #lastAtMs = Date.now()
  #audiences: Record<string, { cohorts: Record<string, number>; lost: number; left: Array<[number, number]> }>
  #members: RollMemberRecord[] = []
  #seatRecords: Uint8Array[] = []
  #revokedCommitments: Record<string, number> = {}
  #pendingRotations = new Map<number, PendingRot>()
  #pendingRevocations = new Set<number>()
  #tree: Tree | null = null
  #seatsRootHex = '0'.repeat(64)

  private constructor(label: string, domain: string, topic: string, atMs: number) {
    this.domain = domain
    this.topic = topic
    this.#lastAtMs = atMs

    this.signerA = makeSigner(deriveSeed(`${label}:signerA`))
    this.signerB = makeSigner(deriveSeed(`${label}:signerB`))
    this.signerC = makeSigner(deriveSeed(`${label}:signerC`))
    this.signerD = makeSigner(deriveSeed(`${label}:signerD`))
    this.rogueSigner = makeSigner(deriveSeed(`${label}:rogue`))
    this.passkey = makeSigner(deriveSeed(`${label}:passkey`))
    this.code = makeSigner(deriveSeed(`${label}:code`))
    this.#allKeys = [this.signerA, this.signerB, this.signerC, this.signerD, this.rogueSigner, this.passkey, this.code]

    const list: SignerList = signerList('rules', USUAL_LIST, {
      [this.signerA.id]: { weight: 1, until: NO_END, since: 0 },
      [this.signerB.id]: { weight: 1, until: NO_END, since: 0 },
      [this.signerC.id]: { weight: 1, until: NO_END, since: 0 },
    }) as SignerList
    const lists = new Map<string, SignerList>()
    const signers = firstSigners(
      {
        devices: { [this.signerA.id]: 0, [this.signerB.id]: 0 },
        proofs: { [this.passkey.id]: 'passkey', [this.code.id]: 'code' },
        helpers: null,
        by: [this.signerC.id],
        waitMs: USUAL_WAIT_MS,
        need: null,
        handed: {},
      },
      [['roots', list]],
      { lists },
    )
    const { step: _s, former: _f, ...now } = signers
    const genesis: GenesisParts = {
      seed: deriveSeed(`${label}:genesis`),
      parts: GENESIS_PARTS.map(name => [
        name,
        name === 'start' ? hexToBytes(firstListsHash(listHashes(now, lists))) : name === 'settings' ? 0 : null,
      ]),
    }
    this.logBytes = genesisId(genesis)
    this.rollLogId = bytesToHex(this.logBytes)
    this.#firstStart = { genesis: showGenesisPart(genesis, 'start')! }
    this.#initialSigners = { log: this.rollLogId, signers, lists, before: new Map() }
    this.#currentSigners = this.#initialSigners

    this.#audiences = Object.fromEntries(
      AUDIENCES.map(name => [name, { cohorts: { [String(AUDIENCE_COHORTS[name])]: NO_END }, lost: 0, left: [] }]),
    )
    this.#rebuildTree()
  }

  static create(label = 'roll-test', opts: { readonly domain?: string; readonly topic?: string; readonly atMs?: number } = {}): TestRollLog {
    return new TestRollLog(label, opts.domain ?? DEFAULT_ROLL_DOMAIN, opts.topic ?? DEFAULT_ROLL_TOPIC, opts.atMs ?? Date.now())
  }

  get epoch(): number { return this.#epoch }
  get batchEpoch(): number { return this.#batchEpoch }
  get seatCount(): number { return this.#members.length }
  get seatsRootHex(): string { return this.#seatsRootHex }
  get currentStep(): StepName { return { number: this.#currentSigners.signers.step.number, hash: this.#currentSigners.signers.step.hash } }
  get domainRootHex(): string { return bytesToHex(this.#tree!.root) }
  get activeSigners(): readonly TestRollSigner[] {
    const list = this.#currentSigners.lists.get('roots')!
    return [this.signerA, this.signerB, this.signerC, this.signerD].filter(s => Object.hasOwn(list.signers, s.id))
  }

  anchor(overrides: Partial<LogRollAnchor> = {}): LogRollAnchor {
    return {
      rollLogId: this.rollLogId,
      domain: this.domain,
      topic: this.topic,
      ...overrides,
    }
  }

  getMember(seat: number): RollMemberRecord | undefined { return this.#members[seat] }

  findMemberBySubjectCommitment(subjectCommitmentHex: string): RollMemberRecord | undefined {
    return this.#members.find(m => m.subjectCommitmentHex === subjectCommitmentHex)
  }

  /** Rotate the Roll log's committee signers via a real passkey+code signed authority step. */
  rotateSigners(
    changes: readonly SignerChange[],
    kinds: Readonly<Record<string, 'device' | 'keyring'>> = {},
    atMs = this.#lastAtMs + 1000,
  ): StepName {
    const before = this.#currentSigners
    const step = { number: before.signers.step.number, hash: hexToBytes(before.signers.step.hash) }
    const askParts: EntryPart[] = [['say/0', 'signers_ask', { changes, step }]]
    const ask = buildShownEntry(this.passkey, askParts, { log: this.logBytes, domain: 'authority', at: atMs })
    const askSeed = sha256Sync(concatBytes(utf8('roll-entry-salt:'), this.logBytes, utf8('authority'), encodeCanonicalCbor([BigInt(atMs), this.passkey.id])))
    const askId = entryId(ask.head, entryRoot(askSeed, askParts))
    const sayParts: EntryPart[] = [['say/0', 'signers_say', { ask: askId, step, word: { yes: true } }]]
    const say = buildShownEntry(this.code, sayParts, { log: this.logBytes, domain: 'authority', at: atMs })
    const shownStep: ShownStep = { ask, words: [say], kinds }

    const state: SignersState = {
      signers: before.signers,
      lists: new Map(before.lists),
      steps: new Map(),
      asks: new Map(),
      before: new Map(before.before),
    }
    const kindOf = (k: string) => (Object.hasOwn(kinds, k) ? kinds[k]! : null)
    askSigners(this.rollLogId, state, bytesToHex(askId), this.passkey.id, changes, before.signers.step, atMs, kindOf)
    const out = saySigners(this.rollLogId, state, bytesToHex(askId), 'say', this.code.id, { yes: true }, before.signers.step, atMs, kindOf)
    if (typeof out === 'object' && 'code' in out) throw new Error(`ROLL_FIXTURE_STEP:${out.code}:${out.reason}`)
    this.#currentSigners = { log: this.rollLogId, signers: state.signers, lists: state.lists, before: state.before }
    this.#steps.push(shownStep)
    this.#lastAtMs = Math.max(this.#lastAtMs, atMs)
    return this.currentStep
  }

  admitMember(params: {
    readonly subjectCommitment: Uint8Array
    readonly handleCommitment?: Uint8Array | null
    readonly deviceKeyIdHex: string
    readonly changingDigest: Uint8Array
    readonly lastingDigest: Uint8Array
    readonly paidUntilMs: number | null
    readonly standing?: boolean
    readonly isAgent?: boolean
    readonly atMs?: number
  }): RollMemberRecord {
    const subjectCommitmentHex = bytesToHex(params.subjectCommitment)
    if (this.#members.some(m => m.subjectCommitmentHex === subjectCommitmentHex)) {
      throw new Error('ROLL_MEMBER_EXISTS: subject commitment already admitted')
    }
    const atMs = params.atMs ?? this.#lastAtMs
    const seat = this.#members.length
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const fact = nextFactHash(this.rollLogId, this.#epoch, `admit:${seat}`)
    const commitment = memberCommitment(params.changingDigest, params.lastingDigest)
    const atMin = Math.max(1, startMinute(atMs))
    const activePaid = params.paidUntilMs !== null && params.paidUntilMs > atMs
    const member: RollMemberRecord = {
      seat,
      subjectCommitmentHex,
      handleCommitmentHex: params.handleCommitment != null ? bytesToHex(params.handleCommitment) : null,
      devices: [params.deviceKeyIdHex],
      changingDigestHex: bytesToHex(params.changingDigest),
      lastingDigestHex: bytesToHex(params.lastingDigest),
      seatCommitmentHex: bytesToHex(commitment),
      verifiedHuman: !(params.isAgent === true),
      paidUntilMs: params.paidUntilMs,
      standing: params.standing === true,
      isAgent: params.isAgent === true,
      secretSinceMin: Math.max(1, atMin - 1),
      continuousSinceMin: activePaid ? atMin : 0,
      lastPaidEndMin: params.paidUntilMs !== null ? endMinute(params.paidUntilMs) : 0,
      lastFactHex: bytesToHex(fact),
      revoked: false,
      rotationNonce: 0,
      retiredChangingDigests: [],
      retiredLastingDigests: [],
    }
    this.#members.push(member)
    this.#rebuildTree()
    return member
  }

  renewMembership(seat: number, paidUntilMs: number | null, atMs = this.#lastAtMs): RollMemberRecord {
    const m = this.#requireHeld(seat)
    const prev = m.paidUntilMs ?? 0
    const next = paidUntilMs ?? 0
    const atMin = Math.max(1, startMinute(atMs))
    const nowFloorMin = endMinute(atMs)
    let continuousSinceMin = m.continuousSinceMin
    let lastPaidEndMin = m.lastPaidEndMin
    if (paidUntilMs === null) {
      if (m.paidUntilMs !== null) lastPaidEndMin = Math.min(endMinute(m.paidUntilMs), nowFloorMin)
      if (continuousSinceMin > 0 && lastPaidEndMin > 0 && (nowFloorMin - lastPaidEndMin) > GRACE_WINDOW_MIN) continuousSinceMin = 0
    } else {
      const nextEndMin = endMinute(paidUntilMs)
      if (paidUntilMs <= atMs) {
        lastPaidEndMin = nextEndMin
        if (continuousSinceMin > 0 && (nowFloorMin - nextEndMin) > GRACE_WINDOW_MIN) continuousSinceMin = 0
      } else {
        const prevEndMin = m.paidUntilMs !== null ? endMinute(m.paidUntilMs) : m.lastPaidEndMin
        if (continuousSinceMin > 0 && prevEndMin > 0) {
          if (Math.max(0, nowFloorMin - prevEndMin) > GRACE_WINDOW_MIN) continuousSinceMin = atMin
        } else {
          continuousSinceMin = atMin
        }
        lastPaidEndMin = nextEndMin
      }
    }
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const updated: RollMemberRecord = {
      ...m,
      paidUntilMs,
      continuousSinceMin,
      lastPaidEndMin,
      lastFactHex: bytesToHex(nextFactHash(this.rollLogId, this.#epoch, `renew:${seat}:${next}`)),
    }
    this.#members[seat] = updated
    if (next < prev) {
      const lost = m.verifiedHuman && !m.isAgent ? [AUDIENCE_CURRENT_MEMBER, AUDIENCE_VOTING_MEMBER] : [AUDIENCE_CURRENT_MEMBER]
      this.#bumpLost(lost, [seat])
    }
    this.#rebuildTree()
    return updated
  }

  setStanding(seat: number, standing: boolean, atMs = this.#lastAtMs): RollMemberRecord {
    const m = this.#requireHeld(seat)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const updated: RollMemberRecord = {
      ...m,
      standing,
      lastFactHex: bytesToHex(nextFactHash(this.rollLogId, this.#epoch, `standing:${seat}`)),
    }
    this.#members[seat] = updated
    if (m.standing && !standing) this.#bumpLost([AUDIENCE_STANDING], [seat])
    this.#rebuildTree()
    return updated
  }

  addDevice(seat: number, deviceKeyIdHex: string, atMs = this.#lastAtMs): RollMemberRecord {
    const m = this.#requireHeld(seat)
    if (m.devices.includes(deviceKeyIdHex)) return m
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const updated: RollMemberRecord = {
      ...m,
      devices: [...m.devices, deviceKeyIdHex].sort(),
      lastFactHex: bytesToHex(nextFactHash(this.rollLogId, this.#epoch, `add-device:${seat}`)),
    }
    this.#members[seat] = updated
    this.#rebuildTree()
    return updated
  }

  queueRotation(params: {
    readonly seat: number
    readonly kind: 'changing' | 'lasting'
    readonly newChangingDigest: Uint8Array
    readonly newLastingDigest?: Uint8Array | null
    readonly removeDeviceKeyIdHex?: string | null
  }): void {
    const m = this.#requireHeld(params.seat)
    this.#pendingRotations.set(params.seat, {
      seat: params.seat,
      kind: params.kind,
      rotationNonce: m.rotationNonce + 1,
      newChangingDigestHex: bytesToHex(params.newChangingDigest),
      newLastingDigestHex: params.kind === 'lasting' && params.newLastingDigest ? bytesToHex(params.newLastingDigest) : null,
      removeDeviceKeyIdHex: params.removeDeviceKeyIdHex ?? null,
    })
  }

  queueRevoke(seat: number): void {
    this.#requireHeld(seat)
    this.#pendingRotations.delete(seat)
    this.#pendingRevocations.add(seat)
  }

  commitBatch(atMs = this.#lastAtMs): number {
    this.#batchEpoch += 1
    this.#minRotationBatchEpoch = this.#batchEpoch
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const touched: number[] = []
    const nowFloorMin = endMinute(atMs)
    const secretSinceMin = Math.max(1, nowFloorMin)

    for (const seat of [...this.#pendingRevocations].sort((a, b) => a - b)) {
      const m = this.#members[seat]!
      const fact = nextFactHash(this.rollLogId, this.#epoch, `revoke:${seat}`)
      const vacant = vacantSeat(hexToBytes(m.seatCommitmentHex), fact)
      this.#revokedCommitments[m.seatCommitmentHex] = this.#batchEpoch
      this.#members[seat] = {
        ...m,
        devices: [],
        changingDigestHex: null,
        seatCommitmentHex: bytesToHex(vacant),
        verifiedHuman: false,
        paidUntilMs: null,
        standing: false,
        secretSinceMin: 0,
        lastPaidEndMin: m.paidUntilMs !== null ? Math.min(endMinute(m.paidUntilMs), nowFloorMin) : m.lastPaidEndMin,
        lastFactHex: bytesToHex(fact),
        revoked: true,
        rotationNonce: m.rotationNonce + 1,
        retiredChangingDigests: m.changingDigestHex ? [...m.retiredChangingDigests, m.changingDigestHex] : m.retiredChangingDigests,
      }
      touched.push(seat)
    }

    for (const rot of [...this.#pendingRotations.values()].sort((a, b) => (a.newChangingDigestHex < b.newChangingDigestHex ? -1 : 1))) {
      const m = this.#members[rot.seat]!
      const nextLastingHex = rot.kind === 'lasting' ? rot.newLastingDigestHex! : m.lastingDigestHex!
      const nextCommitment = memberCommitment(hexToBytes(rot.newChangingDigestHex), hexToBytes(nextLastingHex))
      this.#revokedCommitments[m.seatCommitmentHex] = this.#batchEpoch
      this.#members[rot.seat] = {
        ...m,
        devices: rot.removeDeviceKeyIdHex ? m.devices.filter(d => d !== rot.removeDeviceKeyIdHex) : [...m.devices],
        changingDigestHex: rot.newChangingDigestHex,
        lastingDigestHex: nextLastingHex,
        seatCommitmentHex: bytesToHex(nextCommitment),
        secretSinceMin,
        lastFactHex: bytesToHex(nextFactHash(this.rollLogId, this.#epoch, `rot:${rot.seat}`)),
        rotationNonce: rot.rotationNonce,
        retiredChangingDigests: m.changingDigestHex ? [...m.retiredChangingDigests, m.changingDigestHex] : m.retiredChangingDigests,
        retiredLastingDigests: rot.kind === 'lasting' && m.lastingDigestHex ? [...m.retiredLastingDigests, m.lastingDigestHex] : m.retiredLastingDigests,
      }
      touched.push(rot.seat)
    }

    this.#pendingRevocations.clear()
    this.#pendingRotations.clear()
    this.#bumpLost(AUDIENCES, touched)
    this.#rebuildTree()
    return this.#batchEpoch
  }

  /** Convenience helper for tests exercising downstream verifiers after a committed changing rotation batch. */
  rotateChangingAndCommit(seat: number, newChangingDigest: Uint8Array, removeDeviceKeyIdHex?: string, atMs = this.#lastAtMs): RollMemberRecord {
    this.queueRotation({ seat, kind: 'changing', newChangingDigest, removeDeviceKeyIdHex: removeDeviceKeyIdHex ?? null })
    this.commitBatch(atMs)
    return this.#members[seat]!
  }

  /** Convenience helper for tests exercising downstream verifiers after a committed lasting rotation batch. */
  rotateLastingAndCommit(seat: number, newChangingDigest: Uint8Array, newLastingDigest: Uint8Array, removeDeviceKeyIdHex?: string, atMs = this.#lastAtMs): RollMemberRecord {
    this.queueRotation({ seat, kind: 'lasting', newChangingDigest, newLastingDigest, removeDeviceKeyIdHex: removeDeviceKeyIdHex ?? null })
    this.commitBatch(atMs)
    return this.#members[seat]!
  }

  /** Convenience helper for tests exercising downstream verifiers after a committed revocation batch. */
  revokeAndCommit(seat: number, atMs = this.#lastAtMs): RollMemberRecord {
    this.queueRevoke(seat)
    this.commitBatch(atMs)
    return this.#members[seat]!
  }

  reinstateMember(seat: number, params: {
    readonly newChangingDigest: Uint8Array
    readonly newLastingDigest?: Uint8Array | null
    readonly deviceKeyIdHex?: string | null
    readonly handleCommitment?: Uint8Array | null
    readonly paidUntilMs: number | null
    readonly standing: boolean
    readonly preserveContinuousTenure: boolean
    readonly atMs?: number
  }): RollMemberRecord {
    const m = this.#members[seat]
    if (!m || !m.revoked) throw new Error(`ROLL_SEAT_NOT_REVOKED: seat ${seat} not revoked`)
    const atMs = params.atMs ?? this.#lastAtMs
    const effectiveLastingHex = params.newLastingDigest != null ? bytesToHex(params.newLastingDigest) : m.lastingDigestHex!
    const commitment = memberCommitment(params.newChangingDigest, hexToBytes(effectiveLastingHex))
    const atMin = Math.max(1, startMinute(atMs))
    const nowFloorMin = endMinute(atMs)
    const withinGrace = params.preserveContinuousTenure
      && m.continuousSinceMin > 0
      && m.lastPaidEndMin > 0
      && Math.max(0, nowFloorMin - m.lastPaidEndMin) <= GRACE_WINDOW_MIN
    let continuousSinceMin: number
    let lastPaidEndMin: number
    if (params.paidUntilMs !== null && params.paidUntilMs > atMs) {
      continuousSinceMin = withinGrace ? m.continuousSinceMin : atMin
      lastPaidEndMin = endMinute(params.paidUntilMs)
    } else {
      continuousSinceMin = withinGrace ? m.continuousSinceMin : 0
      lastPaidEndMin = params.paidUntilMs !== null ? endMinute(params.paidUntilMs) : (withinGrace ? m.lastPaidEndMin : 0)
    }
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    this.#lastAtMs = atMs
    const updated: RollMemberRecord = {
      ...m,
      handleCommitmentHex: params.handleCommitment === undefined ? m.handleCommitmentHex : params.handleCommitment === null ? null : bytesToHex(params.handleCommitment),
      devices: params.deviceKeyIdHex ? [params.deviceKeyIdHex] : [],
      changingDigestHex: bytesToHex(params.newChangingDigest),
      lastingDigestHex: effectiveLastingHex,
      seatCommitmentHex: bytesToHex(commitment),
      verifiedHuman: !m.isAgent,
      paidUntilMs: params.paidUntilMs,
      standing: params.standing,
      secretSinceMin: Math.max(1, nowFloorMin),
      continuousSinceMin,
      lastPaidEndMin,
      lastFactHex: bytesToHex(nextFactHash(this.rollLogId, this.#epoch, `reinstate:${seat}`)),
      revoked: false,
    }
    this.#members[seat] = updated
    this.#rebuildTree()
    return updated
  }

  /** Export a cryptographically valid (or intentionally tampered, for refusal tests) `LogRollHead`. */
  exportHead(opts: {
    readonly by?: readonly TestRollSigner[]
    readonly throughMs?: number
    readonly authorityMs?: number
    readonly fakeSeatsRootHex?: string
    readonly earlySingleKey?: TestRollSigner
    readonly useInitialStepOnly?: boolean
    readonly treeOverride?: Tree
    readonly omitSeat0?: boolean
    readonly includeSeat0?: boolean
  } = {}): LogRollHead {
    const tree = opts.treeOverride ?? this.#tree!
    const throughMs = opts.throughMs ?? this.#lastAtMs
    const authorityMs = opts.authorityMs ?? throughMs
    const useSigners = opts.useInitialStepOnly ? this.#initialSigners : this.#currentSigners
    const steps = opts.useInitialStepOnly ? [] : this.#steps
    const signers = opts.by ?? this.activeSigners.slice(0, 2)
    const step: StepName = { number: useSigners.signers.step.number, hash: useSigners.signers.step.hash }

    let word: unknown
    if (opts.earlySingleKey !== undefined) {
      const earlyVote: EarlyVote = {
        vote: makeVote(opts.earlySingleKey, { log: this.logBytes, domain: 'authority', step, throughMs, authorityMs: throughMs, root: tree.root }),
        opens: [],
      }
      word = wordValues(this.#firstStart, this.#initialSigners, 'authority', steps, earlyVote)
    } else {
      const votes = signers.map(s => makeVote(s, { log: this.logBytes, domain: this.domain, step, throughMs, authorityMs, root: tree.root }))
      word = wordValues(this.#firstStart, this.#initialSigners, this.domain, steps, votes)
    }

    const includeSeat0 = opts.includeSeat0 ?? (this.#members.length === 1 && !opts.omitSeat0)
    const paths = rollHeadRowPaths(this.topic, includeSeat0)
    const proof = tree.record(t => { for (const p of paths) t.get(p) }, { neighbours: true })
    const of: SourceOf = [this.logBytes, this.domain]
    const shown: ShownRows = {
      of,
      root: tree.root,
      word,
      rows: paths.map(path => ({ path, taker: null })),
      proof,
    }
    const keys: WholeKey[] = this.#allKeys.map(k => [KEY_SCHEME, k.key] as const)
    return encodeLogRollHead({
      rollLogId: this.rollLogId,
      domain: this.domain,
      topic: this.topic,
      shown,
      keys,
      seatsRootHex: opts.fakeSeatsRootHex ?? this.#seatsRootHex,
    })
  }

  /** Build a second conflicting `LogRollHead` signed by a dishonest quorum over a forged state tree (for equivocation tests). */
  exportEquivocatedHead(opts: {
    readonly throughMs: number
    readonly authorityMs?: number
    readonly forgedEpoch?: number
    readonly forgedBatchEpoch?: number
    readonly forgedMinRotationBatchEpoch?: number
    readonly forgedPlaceMs?: number
    readonly forgedSeatsCount?: number
    readonly forgedAudiencesLost?: Readonly<Record<string, number>>
    readonly forgedRevokedCommitments?: Readonly<Record<string, number>>
    readonly by?: readonly TestRollSigner[]
  }): LogRollHead {
    const seatsCount = opts.forgedSeatsCount ?? this.#members.length
    const audiencesOnly = opts.forgedAudiencesLost !== undefined
    const audiences = audiencesOnly
      ? Object.fromEntries(AUDIENCES.map(name => [
          name,
          { ...this.#audiences[name]!, lost: opts.forgedAudiencesLost![name] ?? this.#audiences[name]!.lost },
        ]))
      : this.#audiences
    const revokedCommitments = opts.forgedRevokedCommitments
      ?? (audiencesOnly ? this.#revokedCommitments : { ...this.#revokedCommitments, ['ee'.repeat(32)]: this.#batchEpoch + 1 })
    const placeMs = opts.forgedPlaceMs ?? (audiencesOnly ? this.#placeMs : this.#placeMs + 777)
    const forgedState = {
      topic: {
        [this.topic]: {
          head: {
            epoch: opts.forgedEpoch ?? this.#epoch,
            batchEpoch: opts.forgedBatchEpoch ?? this.#batchEpoch,
            minRotationBatchEpoch: opts.forgedMinRotationBatchEpoch ?? this.#minRotationBatchEpoch,
            placeMs,
            nextBatchAtMs: this.#nextBatchAtMs,
            seatsCount,
          },
          audiences,
          revokedCommitments,
        },
      },
      export: {
        [this.topic]: {
          seats: [] as Uint8Array[],
        },
      },
    }
    const base = Tree.of(forgedState)
    const usedRecords = opts.forgedSeatsCount !== undefined && opts.forgedSeatsCount >= 0 && opts.forgedSeatsCount <= this.#seatRecords.length
      ? this.#seatRecords.slice(0, opts.forgedSeatsCount)
      : this.#seatRecords
    const forgedTree = usedRecords.length === 0
      ? base
      : (base.with(usedRecords.map((record, i) => ({ path: ['export', this.topic, 'seats', i] as Path, record }))) as Tree)
    if (forgedTree !== base) base.release()
    try {
      const forgedSeatsRootHex = usedRecords.length === 0
        ? '0'.repeat(64)
        : bytesToHex(extractRecordListWitness(forgedTree.prove(['export', this.topic, 'seats', 0]), 0).root)
      return this.exportHead({
        treeOverride: forgedTree,
        throughMs: opts.throughMs,
        fakeSeatsRootHex: forgedSeatsRootHex,
        ...(opts.authorityMs !== undefined ? { authorityMs: opts.authorityMs } : {}),
        ...(opts.by !== undefined ? { by: opts.by } : {}),
        ...(opts.forgedSeatsCount !== undefined ? { includeSeat0: seatsCount === 1 } : {}),
      })
    } finally {
      forgedTree.release()
    }
  }

  openNamedRight(
    seat: number,
    deviceKeyIdHex: string,
    audience: string,
    binding: NamedSeatBinding,
    headOpts?: Parameters<TestRollLog['exportHead']>[0],
  ): { readonly head: LogRollHead; readonly shown: NamedSeatProofPayload } | null {
    const m = this.#members[seat]
    if (!m || m.revoked || !this.#tree) return null
    const cohort = Object.hasOwn(AUDIENCE_COHORTS, audience)
      ? AUDIENCE_COHORTS[audience as keyof typeof AUDIENCE_COHORTS]
      : -1
    if (cohort < 0) return null
    if (bytesToHex(rollSubjectCommitment(binding.accountId, binding.subjectSalt)) !== m.subjectCommitmentHex) return null
    const wantHandle = binding.includeHandle ?? Boolean(m.handleCommitmentHex && binding.handle && binding.handleSalt)
    if (wantHandle) {
      if (!m.handleCommitmentHex || !binding.handle || !binding.handleSalt) return null
      if (bytesToHex(rollHandleCommitment(binding.handle, binding.handleSalt)) !== m.handleCommitmentHex) return null
    }
    const cohorts = memberCohortsList(m)
    const cohortEntry = cohorts.find(([c]) => c === cohort)
    if (!cohortEntry) return null
    const slots = showSeat(
      {
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts,
        subject: hexToBytes(m.subjectCommitmentHex),
        ...(m.handleCommitmentHex ? { handle: hexToBytes(m.handleCommitmentHex) } : {}),
      },
      hexToBytes(deviceKeyIdHex),
      cohort,
      { subject: true, handle: wantHandle },
    )
    if (slots === null) return null
    const proof = this.#tree.record(t => {
      for (const path of rollNamedRightPaths(this.topic, audience, seat, cohort)) t.get(path)
    })
    return {
      head: this.exportHead(headOpts),
      shown: {
        seat,
        cohort,
        untilMinute: cohortEntry[1],
        slotsHex: bytesToHex(slots),
        proofHex: bytesToHex(proof),
        accountId: binding.accountId,
        subjectSaltHex: bytesToHex(binding.subjectSalt),
        ...(wantHandle ? { handle: binding.handle!, handleSaltHex: bytesToHex(binding.handleSalt!), handleAttested: true } : {}),
      },
    }
  }

  openZkSeatWitness(
    seat: number,
    headOpts?: Parameters<TestRollLog['exportHead']>[0],
  ): { readonly head: LogRollHead; readonly unnamed: UnnamedSeat; readonly listWitness: SeatsListWitness } {
    const m = this.#members[seat]
    if (!m || !this.#tree) throw new Error(`ROLL_FIXTURE: unknown seat ${seat}`)
    const witnessBytes = this.#tree.prove(['export', this.topic, 'seats', seat])
    const raw = extractRecordListWitness(witnessBytes, seat)
    return {
      head: this.exportHead(headOpts),
      unnamed: memberUnnamedSeat(m),
      listWitness: {
        root: raw.root,
        depth: raw.depth,
        count: raw.count,
        beside: raw.beside,
        record64: raw.record64,
        namedHalf: raw.record64.slice(32, 64),
      },
    }
  }

  exportPublicSeatsBundle(headOpts?: Parameters<TestRollLog['exportHead']>[0]): PublicSeatsBundle {
    const seats: PublicSeatEntry[] = this.#members.map((m, i) => {
      const u = memberUnnamedSeat(m)
      return {
        seat: i,
        record64Hex: bytesToHex(this.#seatRecords[i]!),
        unnamed: {
          whoHex: bytesToHex(u.who),
          cohorts: u.cohorts.toString(),
          ending: u.ending.toString(),
          end: u.end,
          secretSince: u.secretSince,
          memberSince: u.memberSince,
        },
      }
    })
    return { version: 2, head: this.exportHead(headOpts), seats }
  }

  proveNonRevoked(commitmentHex: string, headOpts?: Parameters<TestRollLog['exportHead']>[0]): LogRollNonRevocationProof {
    const path = rollNonRevocationPath(this.topic, commitmentHex)
    const proof = this.#tree!.record(t => { t.get(path) }, { neighbours: true })
    return {
      version: 1,
      head: this.exportHead(headOpts),
      commitmentHex,
      proofHex: bytesToHex(proof),
    }
  }

  release(): void {
    this.#tree?.release()
    this.#tree = null
  }

  #requireHeld(seat: number): RollMemberRecord {
    const m = this.#members[seat]
    if (!m || m.revoked) throw new Error(`ROLL_SEAT_REVOKED: seat ${seat} missing or revoked`)
    return m
  }

  #bumpLost(names: readonly string[], seats: readonly number[]): void {
    for (const name of names) {
      const row = this.#audiences[name]!
      row.lost = this.#placeMs
      for (const s of seats) row.left.push([s, this.#placeMs])
      if (row.left.length > 32) row.left.splice(0, row.left.length - 32)
    }
  }

  #rebuildTree(): void {
    this.#tree?.release()
    this.#tree = null
    this.#seatRecords = this.#members.length === 0
      ? []
      : [...seatRecords(this.#members.map(m => ({
          fact: hexToBytes(m.lastFactHex),
          seat: m.seat,
          devices: m.devices.map(hexToBytes),
          cohorts: memberCohortsList(m),
          ...(m.revoked ? {} : { subject: hexToBytes(m.subjectCommitmentHex) }),
          ...(!m.revoked && m.handleCommitmentHex ? { handle: hexToBytes(m.handleCommitmentHex) } : {}),
          unnamed: encodeUnnamed(memberUnnamedSeat(m)),
        })))]

    const base = Tree.of({
      topic: {
        [this.topic]: {
          head: {
            epoch: this.#epoch,
            batchEpoch: this.#batchEpoch,
            minRotationBatchEpoch: this.#minRotationBatchEpoch,
            placeMs: this.#placeMs,
            nextBatchAtMs: this.#nextBatchAtMs,
            seatsCount: this.#members.length,
          },
          audiences: this.#audiences,
          revokedCommitments: this.#revokedCommitments,
        },
      },
      export: {
        [this.topic]: {
          seats: [],
        },
      },
    })
    if (this.#seatRecords.length === 0) {
      this.#tree = base
      this.#seatsRootHex = '0'.repeat(64)
      return
    }
    const built = base.with(this.#seatRecords.map((record, i) => ({ path: ['export', this.topic, 'seats', i] as Path, record })))
    base.release()
    if (!(built instanceof Tree)) throw new Error('ROLL_FIXTURE: incomplete tree')
    this.#tree = built
    this.#seatsRootHex = bytesToHex(extractRecordListWitness(built.prove(['export', this.topic, 'seats', 0]), 0).root)
  }
}
