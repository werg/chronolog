import { encodeCanonicalCbor } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { type Codec, decode, decodeValue, encode, HeFormatError } from './codec.js'
import { Committee } from './committee.js'
import { hx, un, vectorEpoch, vectors } from './he.test-support.js'
import { domainId, epochId, H, jobInputs, jobRef, keyId, labelId, rosterDigest, seedCommit, seenDigest, windowLabelId } from './names.js'
import * as records from './records.js'

const codec = (name: string): Codec<unknown> => (records as unknown as Readonly<Record<string, Codec<unknown>>>)[name.split('/')[0]!]!

describe('the records against the reference', () => {
  it.each(Object.entries(vectors.records.good))('%s is read and written as the same bytes', (name, bytes) => {
    expect(hx(encode(codec(name), decode(codec(name), un(bytes))))).toBe(bytes)
  })
  it.each(vectors.records.refused.map(({ record, why, bytes }) => [record, why, bytes] as const))('%s is refused: %s', (record, _why, bytes) => {
    expect(() => decode(codec(record), un(bytes))).toThrow(HeFormatError)
  })
  it('reads every entry with its name before it, and no other record', () => {
    for (const [name, bytes] of Object.entries(vectors.records.good)) {
      const entry = name.split('/')[0]!, payload = un(`82${hx(encodeCanonicalCbor(entry))}${bytes}`)
      if (entry in records.ENTRIES) expect(hx(records.writeEntry(records.readEntry(payload)))).toBe(hx(payload))
      else expect(() => records.readEntry(payload)).toThrow(HeFormatError)
      expect(() => records.readEntry(un(bytes))).toThrow(HeFormatError)
    }
  })
  it('writes nothing that it would not read', () => {
    const good = decode(records.HeComplain, un(vectors.records.good.HeComplain!))
    expect(() => encode(records.HeComplain, { ...good, seat: 13 })).toThrow(HeFormatError)
    expect(() => encode(records.HeComplain, { ...good, seat: 1.5 })).toThrow(HeFormatError)
    expect(() => encode(records.Predicate, { kind: 'choose', k: 2, w: 1, least: 2, most: 1 })).toThrow(HeFormatError)
  })
  it('reads rows, whose maps have no version, and a field that comes later', () => {
    const key = { pkid: new Uint8Array(32), cas: `cas:sha256-${'0'.repeat(64)}`, endsMs: 5n }
    expect(decode(records.ROWS.key, encode(records.ROWS.key, key))).toEqual(key)
    expect(decode(records.ROWS.key, encode(records.ROWS.key, { ...key, rlk: key.cas }))).toEqual({ ...key, rlk: key.cas })
    expect(() => decode(records.ROWS.failed, encodeCanonicalCbor(new Map([['why', 'bored']])))).toThrow(HeFormatError)
  })
  it('puts a result together from its rows, and refuses one with values missing', () => {
    expect(records.resultValues([[1, 2, 3], [4]], [1, 3])).toEqual([[1], [2, 3, 4]])
    expect(() => records.resultValues([[1, 2, 3]], [1, 3])).toThrow(HeFormatError)
  })
})

describe('names against the reference', () => {
  const { ceremony: c, windows: w, job: j } = vectors
  it('hashes under a tag', () => { for (const { tag, x, h } of vectors.hash.cases) expect(hx(H(tag, un(x)))).toBe(h) })
  it('names domains, epochs, keys, labels and windows', () => {
    for (const [name, id, eid] of c.domains) {
      expect(hx(domainId(un(c.log), name))).toBe(id)
      expect(hx(epochId(un(id), BigInt(c.epoch), rosterDigest(c.f, vectorEpoch.seats)))).toBe(eid)
    }
    expect(hx(rosterDigest(c.f, vectorEpoch.seats))).toBe(c.roster_digest)
    expect(hx(keyId(decode(records.KeyRequest, un(c.key_request))))).toBe(c.kid)
    expect(hx(labelId(decode(records.LabelRequest, un(c.label_request))))).toBe(c.lid)
    expect(w.lids.map((_, i) => hx(windowLabelId(un(c.eid), un(w.domain), w.window_ms, BigInt(w.day), i)))).toEqual(w.lids)
  })
  it('commits to seeds, and says what a check saw', () => {
    const commits = c.seeds.map((seed, rank) => seedCommit(un(c.eid), rank, un(seed)))
    expect(commits.map(hx)).toEqual(c.commits)
    expect(c.seats.map((_, seat) => hx(seenDigest(un(c.eid), new Committee(4, 1).ranksOf(seat).map(rank => commits[rank]!))))).toEqual(c.seen)
  })
  it('names a job, and takes its rows by steps and not by bytes', () => {
    expect(hx(jobRef(j.topic, un(j.path), un(j.job)))).toBe(j.job_ref)
    const rows = j.paths.map(path => [un(path), un(path)] as const)
    for (const { inputs, takes } of j.prefixes) expect(jobInputs(records.JobInputs.take(decodeValue(un(inputs))), rows).map(row => hx(row!))).toEqual(takes)
    expect(jobInputs({ list: [un('80'), un('8101')] }, rows).map(row => row && hx(row))).toEqual(['80', null])
  })
  it('numbers subsets and their dealers', () => {
    for (const { n, f, subsets, dealers, ranks_of: ranksOf, dealers_without_seat_0: without } of vectors.committee) {
      const committee = new Committee(n, f)
      expect(committee.subsets).toEqual(subsets)
      expect(subsets.map((_, rank) => committee.dealer(rank))).toEqual(dealers)
      expect(subsets.map((_, rank) => committee.dealer(rank, [0]))).toEqual(without)
      expect(ranksOf.map((_, seat) => committee.ranksOf(seat))).toEqual(ranksOf)
    }
    expect(new Committee(4, 1).dealer(0, [1, 2, 3])).toBeNull()
  })
})
