import { readFileSync } from 'node:fs'
import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { describe, expect, it } from 'vitest'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { prepareProgram } from './finality-runtime.js'
import { checkSequenceHeader, SequenceRuntime, type SequenceBinding } from './sequence-runtime.js'
import {
  bftPolicy, bftVoteMessage, encodeQuorumProof, encodeSequenceHeader, headerNamesIds, packCertificate, sequenceBatchDigest, sequenceCommitteeId, sequenceGenesis,
  sequenceHeader, sequenceHeaderDigest, sequenceIdsRoot, proveBatchId, batchIdAt, sequencePolicyProblem, sequencerPolicy, signSequencerCertificate, unpackCertificate, type SequenceBatch, type SequenceHeader, type SequencePolicy,
} from './settled-sequence.js'

/**
 * What a committee signs (docs/SOVEREIGN_DOMAINS.md §3): a batch's header, from which alone a
 * certificate can be checked. Every encoder agrees on it, and nothing in it can be swapped.
 */

interface Vector { readonly name: string; readonly logId: string; readonly domain: string; readonly batch: SequenceBatch; readonly idsRoot: string; readonly header: string; readonly digest: string }
const vectors = JSON.parse(readFileSync(new URL('../../../test/fixtures/sequence/headers.json', import.meta.url), 'utf8')) as readonly Vector[]

const LOG = 'a'.repeat(64), DOMAIN = 'trades'
const id = (n: number) => n.toString(16).padStart(64, '0')
const FORMAT = 'test/list/v1'
const keys = Array.from({ length: 4 }, (_, i) => {
  const signingSeed = new Uint8Array(32).fill(i + 1)
  return { signingSeed, hex: bytesToHex(mldsa65PublicKeyFromSeedSync(signingSeed)) }
})
const solo = sequencerPolicy(keys[0]!.hex), soloApp = sequencerPolicy(keys[0]!.hex, { stateBefore: FORMAT })
const four = bftPolicy(keys.map(k => k.hex), { stateBefore: FORMAT })
const batch: SequenceBatch = { height: 3, prev: id(77), atMs: 1000, recovery: 1, authorityMs: 990, programs: id(600), ids: [id(1), id(2)], stateBefore: { format: FORMAT, root: id(500), key: 3, authority: id(700) } }
const state = batch.stateBefore!
const { stateBefore: _, ...plain } = batch
const header = sequenceHeader(batch)

/** Three of the four members' precommits for `digest`. */
function precommits(digest: string, options: { logId?: string; domain?: string; epoch?: number; height?: number } = {}): Uint8Array {
  const committee = sequenceCommitteeId(options.logId ?? LOG, options.domain ?? DOMAIN, four, options.epoch ?? 0)
  const message = bftVoteMessage(committee, { type: 'precommit', height: options.height ?? batch.height, round: 0, digest })
  return encodeQuorumProof('bft-qc', [0, 1, 2].map(member => ({ member, signature: signMLDSA65Sync(keys[member]!.signingSeed, message) })))
}
const valid = async (h: SequenceHeader, proof: Uint8Array, of: { logId?: string; domain?: string; epoch?: number; recovery?: number; policy?: SequencePolicy } = {}) =>
  (await checkSequenceHeader({ logId: LOG, domain: DOMAIN, policy: four, epoch: 0, recovery: 1, ...of, header: h, proof })).valid

describe('the header a batch is signed by', () => {
  it('has one encoding and digest in TypeScript, in the pinned verifier and in the vectors', async () => {
    expect(vectors.length).toBeGreaterThanOrEqual(4)
    for (const v of vectors) {
      const h = sequenceHeader(v.batch)
      expect([v.name, h.ids, bytesToHex(encodeSequenceHeader(h)), sequenceBatchDigest(v.logId, v.domain, v.batch)]).toEqual([v.name, v.idsRoot, v.header, v.digest])
      const { proof } = signSequencerCertificate(keys[0]!, v.logId, v.domain, v.batch)
      expect(await checkSequenceHeader({ logId: v.logId, domain: v.domain, policy: v.batch.stateBefore === undefined ? solo : sequencerPolicy(keys[0]!.hex, { stateBefore: v.batch.stateBefore.format }), epoch: 0, recovery: v.batch.recovery, header: h, proof })).toEqual({ valid: true, digest: v.digest })
    }
    expect(new Set(vectors.map(v => v.digest)).size).toBe(vectors.length)
  })

  it('is 129 bytes, or 229 with the application’s state, however many facts the batch names', () => {
    const many = { ...plain, ids: Array.from({ length: 4096 }, (_, i) => id(i + 1)) }
    expect(encodeSequenceHeader(sequenceHeader(many))).toHaveLength(129)
    expect(encodeSequenceHeader(sequenceHeader({ ...many, stateBefore: state }))).toHaveLength(229)
  })
})

describe('a certificate checked from its header alone', () => {
  const digest = sequenceHeaderDigest(LOG, DOMAIN, header), proof = precommits(digest)

  it('stands on its signatures, and names its ids to whoever has them', async () => {
    expect(digest).toBe(sequenceBatchDigest(LOG, DOMAIN, batch))
    expect(await checkSequenceHeader({ logId: LOG, domain: DOMAIN, policy: four, epoch: 0, recovery: 1, header, proof })).toEqual({ valid: true, digest })
    expect(headerNamesIds(header, batch.ids)).toBe(true)
    // Other ids, another order, one left out, one added, and a count that is not theirs
    for (const ids of [[id(1), id(3)], [id(2), id(1)], [id(1)], [id(1), id(2), id(3)], []]) expect(headerNamesIds(header, ids)).toBe(false)
    expect(headerNamesIds({ ...header, count: 3 }, batch.ids)).toBe(false)
  })

  it('falls with any field changed', async () => {
    const changed: SequenceHeader[] = [
      { ...header, height: 4 }, { ...header, prev: id(78) }, { ...header, atMs: 1001 }, { ...header, authorityMs: 991 }, { ...header, count: 1 }, { ...header, count: 3 },
      { ...header, ids: sequenceIdsRoot([id(1), id(3)]) }, { ...header, programs: id(601) }, { ...header, stateBefore: { ...state, root: id(501) } }, { ...header, stateBefore: { ...state, format: 'test/list/v2' } },
      { ...header, stateBefore: { ...state, key: 4 } }, { ...header, stateBefore: { ...state, authority: id(701) } },
    ]
    for (const h of changed) expect([h, await valid(h, proof)]).toEqual([h, false])
    // One member short
    expect(await valid(header, encodeQuorumProof('bft-qc', [0, 1].map(member => ({ member, signature: signMLDSA65Sync(keys[member]!.signingSeed, bftVoteMessage(sequenceCommitteeId(LOG, DOMAIN, four, 0), { type: 'precommit', height: 3, round: 0, digest })) }))))).toBe(false)
  })

  it('is no certificate of another log, domain, binding or height', async () => {
    expect(await valid(header, proof, { logId: 'b'.repeat(64) })).toBe(false)
    expect(await valid(header, proof, { domain: 'other' })).toBe(false)
    expect(await valid(header, proof, { epoch: 5 })).toBe(false)
    expect(await valid(header, precommits(digest, { height: 4 }))).toBe(false)
    expect(await valid(header, precommits(sequenceHeaderDigest(LOG, 'other', header)))).toBe(false)
  })

  it('names the recovery its chain stands after: a lower number is refused, a higher one is asked about, whoever signs', async () => {
    const at = (recovery: number) => { const h = { ...header, recovery }; return valid(h, precommits(sequenceHeaderDigest(LOG, DOMAIN, h))) }
    expect(await at(1)).toBe(true)
    expect(await at(0)).toBe(false)
    await expect(at(2)).rejects.toThrow('SEQUENCE_RECOVERY_UNKNOWN')
    // The same signatures under the number of the reader's own binding
    expect(await valid(header, proof, { recovery: 2 })).toBe(false)
    await expect(valid(header, proof, { recovery: 0 })).rejects.toThrow('SEQUENCE_RECOVERY_UNKNOWN')
  })

  it('shows one of its ids without the others', () => {
    for (const ids of [batch.ids, Array.from({ length: 1000 }, (_, i) => id(i + 1))]) {
      const h = sequenceHeader({ ...batch, ids }), last = ids.length - 1, shown = proveBatchId(ids, last)
      expect(batchIdAt(h, last, shown)).toBe(ids[last])
      expect(batchIdAt(h, 0, shown)).toBeNull()
      expect(batchIdAt({ ...h, ids: sequenceIdsRoot([id(9)]) }, last, shown)).toBeNull()
      expect(shown.length).toBeLessThan(64 * 32)
    }
  })

  it('names the application’s state exactly where the policy asks for it, whoever signs', async () => {
    const { stateBefore: _state, ...bare } = header
    // Signed by the right members all the same
    expect(await valid(bare, precommits(sequenceHeaderDigest(LOG, DOMAIN, bare)))).toBe(false)
    const signed = signSequencerCertificate(keys[0]!, LOG, DOMAIN, batch).proof
    expect(await valid(header, signed, { policy: soloApp })).toBe(true)
    expect(await valid(header, signed, { policy: solo })).toBe(false)
    for (const bad of [false, true, '', 'With Space', 'x'.repeat(33), 'a\0b']) expect([bad, sequencePolicyProblem({ ...solo, stateBefore: bad })]).not.toEqual([bad, null])
    // The right root in another format, signed by the right members
    const other: SequenceHeader = { ...header, stateBefore: { ...state, format: 'test/list/v2' } }
    expect(await valid(other, precommits(sequenceHeaderDigest(LOG, DOMAIN, other)))).toBe(false)
    expect(sequencePolicyProblem({ ...solo, stateBefore: 'x'.repeat(32) })).toBeNull()
  })

  it('says what is wrong with a header that is none, instead of judging it', async () => {
    for (const bad of [{ ...header, count: 4097 }, { ...header, height: 0 }, { ...header, ids: 'xy' }, { ...header, programs: 'xy' }, { ...header, recovery: -1 }, { ...header, recovery: undefined }, { ...header, stateBefore: null }, { ...header, stateBefore: { ...state, format: 'X' } }, { ...header, stateBefore: { ...state, root: 'xy' } },
      { ...header, stateBefore: { ...state, authority: 'xy' } }, { ...header, stateBefore: { ...state, key: 2 ** 32 } }, { ...header, stateBefore: { format: FORMAT, root: id(500) } }]) {
      await expect(checkSequenceHeader({ logId: LOG, domain: DOMAIN, policy: four, epoch: 0, recovery: 1, header: bad as unknown as SequenceHeader, proof })).rejects.toThrow('SEQUENCE_HEADER_INVALID')
    }
  })

  it('is what a full replica takes: the ids it is sent with must be the header’s', async () => {
    const packed = packCertificate({ v: 1, logId: LOG, domain: DOMAIN, batch, proof })
    expect(unpackCertificate(LOG, DOMAIN, packed).batch).toEqual(batch)
    await prepareProgram(SEQUENCE_PROGRAM, undefined)
    const binding: SequenceBinding = { from: 0, policy: four, program: SEQUENCE_PROGRAM, recovery: 1 }
    const take = (b: SequenceBatch) => new SequenceRuntime({ logId: LOG }).take({ v: 1, logId: LOG, domain: DOMAIN, batch: b, proof }, [binding])
    expect(await take(batch)).toBe('added')
    expect(await take({ ...batch, ids: [id(1), id(3)] })).toBe('unjudged')
    expect(await take({ ...batch, ids: [id(1)] })).toBe('unjudged')
    expect(await take({ ...batch, stateBefore: { ...state, root: id(501) } })).toBe('unjudged')
    expect(await take(plain)).toBe('unjudged')
  })
})

describe('the time of a chain', () => {
  const key = keys[0]!, policy = sequencerPolicy(key.hex, { windowMs: 100 }), binding: SequenceBinding = { from: 0, policy, program: SEQUENCE_PROGRAM, recovery: 0 }
  it('goes up with every batch: no two heights share one', async () => {
    await prepareProgram(SEQUENCE_PROGRAM, undefined)
    const genesis = sequenceGenesis(LOG, DOMAIN)
    for (const [step, height] of [[-1, 1], [0, 1], [1, 2]] as const) {
      const r = new SequenceRuntime({ logId: LOG })
      const first: SequenceBatch = { height: 1, prev: genesis.head, recovery: 0, programs: id(600), atMs: 1000, authorityMs: 900, ids: [] }
      const second: SequenceBatch = { height: 2, prev: sequenceBatchDigest(LOG, DOMAIN, first), recovery: 0, programs: id(600), atMs: 1000 + step, authorityMs: 900, ids: [] }
      for (const b of [first, second]) await r.take(signSequencerCertificate(key, LOG, DOMAIN, b), [binding])
      const segment = { from: Number.NEGATIVE_INFINITY, until: Number.POSITIVE_INFINITY, bindings: [binding] }
      expect([step, r.evaluate(DOMAIN, { segment, held: [], ceiling: 5000 }).chain.height]).toEqual([step, height])
    }
  })
})
