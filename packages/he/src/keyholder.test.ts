/** `he.wasm` and a keyholder against the independent reference (rust/he/ref), byte for byte. */
import { beforeAll, describe, expect, it } from 'vitest'
import { decode, encode } from './codec.js'
import { type He, loadHe, plaintext } from './he.js'
import { digestsOf, expectBytes, hx, MemoryStore, un, vectorEpoch, vectors, vectorStore } from './he.test-support.js'
import { type EvalInput, type Keyholder, nameOf, payloadDigest } from './keyholder.js'
import { HeError } from './module.js'
import { boxId, H, openedDigest } from './names.js'
import { Contribution, HeHeader, HeResult, HeShare, Job, KeyRequest, LabelRequest, Predicate, SealInput } from './records.js'

let he: He
let seats: readonly Keyholder[]
beforeAll(async () => {
  he = await loadHe()
  seats = vectors.ceremony.seats.map(({ id, dk_seed: dk }, seat) => he.keyholder(vectorEpoch, { id: un(id), dk: un(dk), store: vectorStore([0, 1, 2, 3].filter(rank => rank !== seat)) }))
})
const coefficients = (of: readonly (readonly [number, number])[]): Int32Array => {
  const out = new Int32Array(4096)
  for (const [i, c] of of) out[i] = c
  return out
}
/** What each subset's payload is, cut out of the seats' posts. */
function payloads(post: (seat: Keyholder) => { readonly message: { readonly items: readonly (readonly [number, Uint8Array])[] }; readonly content: Uint8Array }): readonly Uint8Array[] {
  const out: Uint8Array[] = []
  for (const seat of seats) {
    const { message: { items }, content } = post(seat), length = content.length / items.length
    items.forEach(([rank], i) => { out[rank] = content.slice(i * length, (i + 1) * length) })
  }
  return out
}

describe('he.wasm against the reference', () => {
  it('hashes as TypeScript does', () => { for (const { tag, x, h } of vectors.hash.cases) expect(hx(he.wasm.bytes('hash', { tag, x: un(x) }))).toBe(h) })
  it('makes boxes, opens them either way, and refuses a changed one', () => {
    for (const c of vectors.box.cases) {
      const at = { eid: un(c.eid), from: c.from, to: c.to }, count = c.seeds.length
      expect(hx(he.wasm.bytes('box_seal', { ...at, ek: un(c.ek), coins: un(c.coins), seeds: c.seeds.map(un) }))).toBe(c.box)
      expect(he.wasm.list('box_open', { ...at, dk: un(c.dk_seed), box: un(c.box), count }).map(hx)).toEqual(c.seeds)
      expect(he.wasm.list('box_open_with_coins', { ...at, ek: un(c.ek), coins: un(c.coins), box: un(c.box), count }).map(hx)).toEqual(c.seeds)
      expect(() => he.wasm.list('box_open', { ...at, dk: un(c.dk_seed), box: un(c.refused), count })).toThrow(HeError)
    }
  })
  it('opens what was sealed to a label, and nothing that was crafted', () => {
    for (const c of vectors.lkem) {
      expect(he.openKems(un(c.lid), c.sigmas.map(un), [un(c.ct), ...c.not_open.map(un), new Uint8Array()]).map(k => k && hx(k))).toEqual([c.k, ...c.not_open.map(() => null), null])
      expect(hx(boxId(un(c.ct)))).toBe(c.box_id)
    }
  })
  it('opens re-sealed seeds', () => {
    const r = vectors.reseal
    expect(he.openResealed(un(r.new_lid), r.new_sigmas.map(un), r.items.map(i => un(i.payload))).map(s => s && hx(s))).toEqual(r.items.map(i => i.opens_to))
  })
  it('makes a person\'s key, encrypts, computes and decrypts', () => {
    for (const s of vectors.single.items.filter(({ set }) => set === 'B12')) {
      const { secretKey, publicKey } = he.keygen({ set: 'B12', t: Number(s.t), seed: un(s.seed) })
      expect(hx(secretKey)).toBe(s.secret_key)
      expectBytes(publicKey, s.public_key)
      const ct = he.encrypt(publicKey, coefficients(s.query), un(s.enc_seed))
      expectBytes(ct, s.ct.bytes)
      const answer = he.mulPlain(ct, Int32Array.from(s.items))
      expectBytes(answer, s.answer.bytes)
      const { values, noise } = he.decrypt(secretKey, answer)
      expect([...values.slice(0, s.values.length)].map(Number)).toEqual(s.values)
      expect(noise).toBe(BigInt(s.noise))
      expect(he.decrypt(secretKey, answer, noise).noise).toBe(noise)
      expect(() => he.decrypt(secretKey, answer, noise - 1n)).toThrow(new HeError('bound', 'decrypt_single'))
    }
  })
  it('states what a contributor proves', () => {
    expect(hx(he.wasm.fields<{ stdout: Uint8Array }>('seal_statement', sealInput()).stdout)).toBe(vectors.seal.stdout)
  })
  function sealInput(): Uint8Array {
    const j = vectors.seal as unknown as { readonly key_seed: string; readonly enc_seed: string; readonly m: readonly (readonly [number, number])[]; readonly pred: SealInput['pred']; readonly ctx: string; readonly input: typeof vectors.seal.input }
    const { publicKey } = he.keygen({ set: 'B12', seed: un(j.key_seed) })
    const input = encode(SealInput, { pk: publicKey, m: plaintext('B12', 65536, coefficients(j.m)), seed: un(j.enc_seed), pred: j.pred, ctx: un(j.ctx) })
    expectBytes(input, j.input)
    return input
  }
  it('refuses a contribution that breaks its own predicate', () => {
    const { publicKey } = he.keygen({ set: 'B12' }), vote = { publicKey, predicate: { kind: 'choose', k: 3, w: 1, least: 1, most: 1 } as const, ctx: new Uint8Array(32) }
    expect(he.contribution({ ...vote, coefficients: Int32Array.of(0, 1) }).run.stdout).toHaveLength(128)
    expect(() => he.contribution({ ...vote, coefficients: Int32Array.of(1, 1) })).toThrow(new HeError('predicate', 'seal_statement'))
  })
})

describe('a keyholder against the reference', () => {
  it('makes a computation key', () => {
    for (const v of [vectors.b12_n4, vectors.job.key]) {
      const request = decode(KeyRequest, un(v.request))
      for (const seat of seats) digestsOf(seat.keyParts(request).message.items, v.part_digests)
      const { message, content } = seats[0]!.confirm('bgv', request, payloads(seat => seat.keyParts(request)))
      expect(hx(message.ref)).toBe(v.kid)
      expectBytes(content, v.public_key)
      expect(hx(message.digest)).toBe(v.pkid)
    }
  })
  it('makes a relinearisation key in two rounds', () => {
    const v = vectors.b13_n4, request = decode(KeyRequest, un(v.request))
    for (const seat of seats) digestsOf(seat.relinParts(request, null).message.items, v.rkg1_digests)
    const sum = seats[1]!.confirm('rkg1', request, payloads(seat => seat.relinParts(request, null)))
    expect(hx(sum.message.digest)).toBe(v.rkg1_sum_digest)
    for (const seat of seats) digestsOf(seat.relinParts(request, sum.content).message.items, v.rkg2_digests)
    expect(hx(seats[2]!.confirm('rlk', request, payloads(seat => seat.relinParts(request, sum.content)), sum.content).message.digest)).toBe(v.relin_key_digest)
  })
  it('makes a label\'s key, and hands it on to the next epoch', () => {
    for (const v of vectors.lkem) {
      const request = decode(LabelRequest, un(v.request))
      if (hx(request.eid) !== vectors.ceremony.eid) continue
      for (const seat of seats) digestsOf(seat.labelParts(request).message.items, v.part_digests)
      const { message, content } = seats[3]!.confirm('lk', request, payloads(seat => seat.labelParts(request)))
      expect([hx(message.ref), hx(message.digest), hx(content)]).toEqual([v.lid, v.pkid, v.b])
    }
    const r = vectors.reseal
    for (const { rank, payload, digest } of r.items) expect(hx(payloadDigest('reseal', rank, un(payload)))).toBe(digest)
    for (const { seed_a: seed, payload } of r.items) expect(hx(he.wasm.bytes('reseal', { seed: un(seed), lid: un(r.old_lid), next: un(r.new_lid), b: un(r.new_b) }))).toBe(payload)
  })
  it('makes the roots of a day, and the proofs of each part', () => {
    const w = vectors.windows, days = seats.map(seat => seat.dayRoot(un(w.domain), w.window_ms, BigInt(w.day)))
    expect(days.map(({ root }) => hx(root.root))).toEqual(w.roots)
    const at = he.windowOf(vectorEpoch, un(w.domain), w.window_ms, BigInt(w.time_ms))
    expect([at.window, hx(at.lid)]).toEqual([w.window, w.lids[w.window]])
    const parts = w.proofs.map((proofs, rank) => ({
      part: days[proofs[0]!.seat]!.part(rank, w.window),
      proofs: proofs.map(({ seat, path }) => {
        const proof = days[seat]!.proof(rank, w.window)
        expect(proof.map(hx)).toEqual(path)
        return { seat, root: days[seat]!.root.root, path: proof }
      }),
    }))
    expect(parts.map(({ part }) => hx(part))).toEqual(w.parts.map(of => of[w.window]))
    const key = he.windowKey(vectorEpoch, at, parts)
    expect([hx(key.b), hx(key.pkid)]).toEqual([w.public_key, w.pkid])
    // A part with one root, with one member's root twice, and one that somebody chose
    const wrong = (proofs: (typeof parts)[number]['proofs'], part = parts[0]!.part) => () => he.windowKey(vectorEpoch, at, [{ part, proofs }, ...parts.slice(1)])
    const { proofs, part } = parts[0]!, chosen = part.slice()
    chosen[0]! ^= 1
    for (const attempt of [wrong(proofs.slice(1)), wrong([proofs[0]!, proofs[0]!]), wrong(proofs, chosen)]) expect(attempt).toThrow(HeError)
  })
  it('opens a window', () => {
    const w = vectors.windows, seeds: Uint8Array[] = []
    for (const seat of seats) for (const [, of] of seat.reveal([{ lid: un(w.lids[w.window]!) }]).labels) for (const [rank, seed] of of) seeds[rank] = seed
    expect(seeds.map(hx)).toEqual(w.window_seeds.map(of => of[w.window]))
    expect(hx(openedDigest(seeds))).toBe(w.opened)
  })
  it('runs a job from its rows to its values', () => {
    const j = vectors.job, request = decode(KeyRequest, un(j.key.request)), job = decode(Job, un(j.job))
    const { content: publicKey } = seats[0]!.confirm('bgv', request, payloads(seat => seat.keyParts(request)))
    const pkid = H('pk', publicKey)
    const inputs = j.inputs.map(({ m, seed, ok, row }): EvalInput => {
      const content = he.encrypt(publicKey, coefficients(m), un(seed)), r = contribution(un(row))
      // A proof that does not hold proves nothing
      return { row: un(row), content, proved: ok ? Uint8Array.of(...pkid, ...r.ctid, ...H('pred', r.predicate), ...r.ctx) : null }
    })
    const two = seats[2]!, run = two.evaluate(un(j.job_ref), job, { request, publicKey }, inputs, () => { throw new Error('no content is named') })!
    expect(hx(run.header)).toBe(j.header)
    run.outputs.forEach((output, i) => { expectBytes(output, j.outputs[i]!.bytes) })
    expect(hx(encode(HeHeader, two.header(un(j.job_ref), run).message as HeHeader))).toBe(j.he_header)
    const shares = two.shares(request, run)
    expect(hx(shares.content)).toBe(j.he_share_content)
    expect(hx(encode(HeShare, shares.message))).toBe(j.he_share)
    for (const seat of seats) digestsOf(seat.shares(request, run).message.items, j.share_digests)
    const result = two.result(request, run.header, payloads(seat => seat.shares(request, run)))
    expect(result.values).toEqual(j.values)
    expect(hx(encode(HeResult, result))).toBe(j.he_result)
  })
  const contribution = (row: Uint8Array): { readonly ctid: Uint8Array; readonly ctx: Uint8Array; readonly predicate: Uint8Array } => {
    const { ctid, ctx, pred } = decode(Contribution, row)
    return { ctid, ctx, predicate: encode(Predicate, pred) }
  }
  it('names content as a log does', () => {
    for (const { len, fill, name } of vectors.content) expect(nameOf(Uint8Array.from({ length: len }, (_, i) => fill === 'zero' ? 0 : i % 251))).toBe(name)
  })
  it('takes from a box only what is as committed', () => {
    const { seats: roster, seeds, commits, eid } = vectors.ceremony, store = vectorStore([0]), seat = he.keyholder(vectorEpoch, { id: un(roster[3]!.id), dk: un(roster[3]!.dk_seed), store })
    const hand = (rank0: string, rank1: string): void => {
      const box = he.wasm.bytes('box_seal', { eid: un(eid), from: 2, to: 3, ek: un(roster[3]!.ek), coins: new Uint8Array(32), seeds: [un(rank0), un(rank1)] })
      seat.handed({ epoch: vectorEpoch.number, seat: 2, to: 3, ranks: [0, 1], box }, commits.map(un))
    }
    const held = (): readonly boolean[] => [0, 1].map(rank => seat.holds(rank, un(commits[rank]!)))
    hand(seeds[0]!, seeds[2]!)
    expect(held()).toEqual([true, false])
    hand(seeds[2]!, seeds[1]!)
    expect(held()).toEqual([true, true])
  })
  it('deals the same again, and erases all that it has', () => {
    const store = new MemoryStore(), { id, dk_seed: dk } = vectors.ceremony.seats[1]!, seat = he.keyholder(vectorEpoch, { id: un(id), dk: un(dk), store })
    expect(seat.deal([0, 2], 0)).toEqual(seat.deal([0, 2], 0))
    expect(seat.deal([0, 2], 1)).not.toEqual({ ...seat.deal([0, 2], 0), deal: 1 })
    expect(() => seat.deal([1], 2)).toThrow('HE_RANK')
    store.set('another', new Uint8Array(1))
    seat.ready()
    expect([...store.names()].filter(name => name.includes('/deal/'))).toEqual([])
    seat.erase()
    expect([...store.names()]).toEqual(['another'])
  })
})
