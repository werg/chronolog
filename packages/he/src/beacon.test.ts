/** Ungrindable epoch beacons (docs/HOMOMORPHIC.md §6.8): refusals first, then determinism and uniqueness against reference vectors. */
import { concatBytes, encodeCanonicalCbor } from '@chronolog/canonical'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  beacon, beaconFromLabelRow, beaconFromSeeds, beaconLabel, beaconRequest, beaconWindow, deriveBeacon, epochEndMs,
  HE_CRYPTO_REVIEW_STATUS, HeBeaconError, settleBeaconReveals, windowEndMs,
} from './beacon.js'
import { decodeValue, encode, HeFormatError } from './codec.js'
import { type He, loadHe } from './he.js'
import { hx, un, vectorEpoch, vectors, vectorStore } from './he.test-support.js'
import type { Keyholder } from './keyholder.js'
import { DAY_MS, labelId, le, openedDigest, u64be } from './names.js'
import { type HeReveal, type Rows, ROWS } from './records.js'
import { type FinalQueries, finalState, HeState, StateMovedError } from './state.js'

const DOMAIN = un(vectors.windows.domain)
const OTHER_DOMAIN = new Uint8Array(32).fill(0x42)
const PROGRAM = new Uint8Array(32).fill(0x99)
const ROLL_ROOT_A = new Uint8Array(32).fill(0xaa)
const ROLL_ROOT_B = new Uint8Array(32).fill(0xbb)

let he: He
let seats: readonly Keyholder[]

beforeAll(async () => {
  he = await loadHe()
  seats = vectors.ceremony.seats.map(({ id, dk_seed: dk }, seat) =>
    he.keyholder(vectorEpoch, { id: un(id), dk: un(dk), store: vectorStore([0, 1, 2, 3].filter(rank => rank !== seat)) }),
  )
})

interface MockStateData {
  readonly epoch?: Rows['epoch'] | null
  readonly label?: Rows['label'] | null
  readonly refused?: Rows['refused'] | null
  readonly settled?: readonly (Uint8Array | null)[] | null
}

function makeMockState(lid: Uint8Array, data: MockStateData): HeState {
  const epochKey = hx(u64be(vectorEpoch.number))
  const lidHex = hx(lid)
  return new HeState(async (name, ask) => {
    if (name === 'he/read/1') {
      const [table, key] = decodeValue(ask) as readonly [string, Uint8Array]
      if (table === 'epoch' && hx(key) === epochKey) {
        return data.epoch == null ? new Uint8Array() : encode(ROWS.epoch, data.epoch)
      }
      if (table === 'label' && hx(key) === lidHex) {
        return data.label == null ? new Uint8Array() : encode(ROWS.label, data.label)
      }
      if (table === 'refused' && hx(key) === lidHex) {
        return data.refused == null ? new Uint8Array() : encode(ROWS.refused, data.refused)
      }
      return new Uint8Array()
    }
    if (name === 'he/settled/1') {
      const [ref, kind] = decodeValue(ask) as readonly [Uint8Array, string]
      if (hx(ref) === lidHex && kind === 'reveal') {
        return encodeCanonicalCbor(data.settled === undefined || data.settled === null ? null : [...data.settled])
      }
      return encodeCanonicalCbor(null)
    }
    return encodeCanonicalCbor(null)
  })
}

const readyEpochRow: Rows['epoch'] = {
  eid: vectorEpoch.eid,
  f: vectorEpoch.f,
  n: vectorEpoch.seats.length,
  startDay: vectorEpoch.startDay,
  days: vectorEpoch.days,
  tailDays: vectorEpoch.tailDays,
}

describe('epoch beacon refusals', () => {
  it('refuses early reads prior to window or epoch close across every entry point', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    const closesAt = windowEndMs(at)
    const seeds = w.window_seeds.map(of => un(of[w.window]!))
    const opened = openedDigest(seeds)
    const windowRow: Rows['label'] = {
      kind: 'window',
      eid: vectorEpoch.eid,
      domain: DOMAIN,
      day: at.day,
      window: at.window,
      windowMs: at.windowMs,
      endsMs: closesAt,
      open: opened,
    }
    const state = makeMockState(at.lid, { epoch: readyEpochRow, label: windowRow, settled: seeds })
    const earlyMs = closesAt - 1n

    await expect(beacon(DOMAIN, vectorEpoch, { state, target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: earlyMs }))
      .rejects.toThrow(HeBeaconError)
    await expect(beacon(DOMAIN, vectorEpoch, { state, target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: earlyMs }))
      .rejects.toMatchObject({ name: 'HeBeaconError', code: 'HE_BEACON', reason: 'early' })
    await expect(state.beacon(DOMAIN, vectorEpoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: earlyMs }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'early' })
    await expect(he.beacon(DOMAIN, vectorEpoch, { state, target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: earlyMs }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'early' })

    expect(() => beaconFromSeeds({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, seeds, expectedOpened: opened, closesAtMs: closesAt, closedThroughMs: earlyMs }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'early' }) as Error)
    expect(() => beaconFromLabelRow(DOMAIN, vectorEpoch, at.lid, windowRow, { closedThroughMs: earlyMs }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'early' }) as Error)

    const reveals = seats.map(seat => seat.reveal([{ lid: at.lid }]))
    expect(() => settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, reveals, closesAtMs: closesAt, closedThroughMs: earlyMs }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'early' }) as Error)

    // Named beacon with default epoch-end condition refuses 1 ms before epochEndMs
    const req = beaconRequest({ epoch: vectorEpoch, scope: { domain: DOMAIN, topic: 'gov/beacon', program: PROGRAM }, context: ROLL_ROOT_A })
    const namedLid = labelId(req)
    const namedRow: Rows['label'] = { kind: 'named', eid: vectorEpoch.eid, pkid: new Uint8Array(32).fill(1), cas: `cas:sha256-${'0'.repeat(64)}`, open: opened }
    const namedState = makeMockState(namedLid, { epoch: readyEpochRow, label: namedRow, settled: seeds })
    await expect(beacon(DOMAIN, vectorEpoch, { state: namedState, target: { kind: 'named', request: req }, closedThroughMs: epochEndMs(vectorEpoch) - 1n }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'early' })
  })

  it('refuses unopened labels, partial reveals, and missing subset seeds', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    const closesAt = windowEndMs(at)
    const seeds = w.window_seeds.map(of => un(of[w.window]!))
    const unopenedRow: Rows['label'] = {
      kind: 'window',
      eid: vectorEpoch.eid,
      domain: DOMAIN,
      day: at.day,
      window: at.window,
      windowMs: at.windowMs,
      endsMs: closesAt,
    }
    const unopenedState = makeMockState(at.lid, { epoch: readyEpochRow, label: unopenedRow, settled: [seeds[0]!, null, seeds[2]!, seeds[3]!] })
    await expect(beacon(DOMAIN, vectorEpoch, { state: unopenedState, target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window }, closedThroughMs: closesAt }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    expect(() => beaconFromLabelRow(DOMAIN, vectorEpoch, at.lid, unopenedRow, { closedThroughMs: closesAt }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'not-open' }) as Error)

    // Label row claims open, but settled reveals are still incomplete
    const partialSettledState = makeMockState(at.lid, {
      epoch: readyEpochRow,
      label: { ...unopenedRow, open: openedDigest(seeds) },
      settled: [seeds[0]!, seeds[1]!, null, seeds[3]!],
    })
    await expect(beacon(DOMAIN, vectorEpoch, { state: partialSettledState, target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'not-open' })

    expect(() => beaconFromSeeds({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, seeds: seeds.slice(0, 3) }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'not-open' }) as Error)
  })

  it('refuses insufficient quorum, duplicate seat posts, non-member votes, and conflicting quorums in settleBeaconReveals', () => {
    const w = vectors.windows
    const lid = un(w.lids[w.window]!)
    const honest = seats.map(seat => seat.reveal([{ lid }]))

    // f = 1 seat alone cannot settle any subset
    expect(() => settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid, reveals: [honest[0]!] }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'quorum' }) as Error)

    // Only 2 of 4 seats leave A_0 = {1, 2, 3} and A_1 = {0, 2, 3} with just 1 vote (< f + 1 = 2)
    expect(() => settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid, reveals: [honest[0]!, honest[1]!] }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'quorum' }) as Error)

    // Same seat posting twice must NEVER count twice toward f + 1 quorum
    expect(() => settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid, reveals: [honest[0]!, honest[0]!, honest[1]!, honest[1]!] }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'quorum' }) as Error)

    // Non-member seat voting on rank 0 (seat 0 is NOT in A_0 = {1, 2, 3}) and out-of-range seat 9 are ignored
    const bogusNonMember: HeReveal = { seat: 0, labels: [[lid, [[0, un(w.window_seeds[0]![w.window]!)]]]] }
    const bogusOutOfRange: HeReveal = { seat: 9, labels: [[lid, [[0, un(w.window_seeds[0]![w.window]!)]]]] }
    expect(() => settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid, reveals: [honest[1]!, bogusNonMember, bogusOutOfRange] }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'quorum' }) as Error)

    // Non-32-byte seed is ignored and expectedOpened mismatch is refused as corrupt
    expect(() => beaconFromSeeds({ domain: DOMAIN, epoch: vectorEpoch, lid, seeds: [new Uint8Array(31), new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)] }))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'corrupt' }) as Error)
    expect(() => settleBeaconReveals({
      domain: DOMAIN,
      epoch: vectorEpoch,
      lid,
      reveals: honest,
      expectedOpened: new Uint8Array(32).fill(0xff),
    })).toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'corrupt' }) as Error)
  })

  it('refuses unready, mismatched, missing, refused, or corrupted epoch/label rows', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    const closesAt = windowEndMs(at)
    const seeds = w.window_seeds.map(of => un(of[w.window]!))
    const opened = openedDigest(seeds)
    const windowRow: Rows['label'] = {
      kind: 'window',
      eid: vectorEpoch.eid,
      domain: DOMAIN,
      day: at.day,
      window: at.window,
      windowMs: at.windowMs,
      endsMs: closesAt,
      open: opened,
    }
    const target = { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } as const

    // Epoch not ready
    await expect(beacon(DOMAIN, vectorEpoch, { state: makeMockState(at.lid, { epoch: null, label: windowRow, settled: seeds }), target }))
      .rejects.toMatchObject({ name: 'HeBeaconError', reason: 'epoch-not-ready' })

    // Epoch row eid mismatch
    await expect(beacon(DOMAIN, vectorEpoch, {
      state: makeMockState(at.lid, { epoch: { ...readyEpochRow, eid: new Uint8Array(32).fill(7) }, label: windowRow, settled: seeds }),
      target,
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'epoch-mismatch' })

    // Label refused
    await expect(beacon(DOMAIN, vectorEpoch, {
      state: makeMockState(at.lid, { epoch: readyEpochRow, refused: { why: 'ended' }, label: null, settled: null }),
      target,
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'label-refused' })

    // Label missing
    await expect(beacon(DOMAIN, vectorEpoch, {
      state: makeMockState(at.lid, { epoch: readyEpochRow, label: null, settled: null }),
      target,
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'label-missing' })

    // Settled seeds do not hash to label.open (corrupted state)
    const tamperedSeeds = seeds.map((s, i) => i === 0 ? s.map(b => b ^ 1) : s)
    await expect(beacon(DOMAIN, vectorEpoch, {
      state: makeMockState(at.lid, { epoch: readyEpochRow, label: windowRow, settled: tamperedSeeds }),
      target,
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'corrupt' })

    // Label row kind mismatch (named row returned for window target)
    const wrongKindRow: Rows['label'] = { kind: 'named', eid: vectorEpoch.eid, pkid: new Uint8Array(32), cas: `cas:sha256-${'0'.repeat(64)}`, open: opened }
    await expect(beacon(DOMAIN, vectorEpoch, {
      state: makeMockState(at.lid, { epoch: readyEpochRow, label: wrongKindRow, settled: seeds }),
      target,
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'scope-mismatch' })

    // Window row domain mismatch
    expect(() => beaconFromLabelRow(OTHER_DOMAIN, vectorEpoch, at.lid, windowRow))
      .toThrow(expect.objectContaining({ name: 'HeBeaconError', reason: 'scope-mismatch' }) as Error)
  })

  it('refuses changing prior Roll root (context) or scope after reveal', async () => {
    const reqA = beaconRequest({ epoch: vectorEpoch, scope: { domain: DOMAIN, topic: 'gov/beacon', program: PROGRAM }, context: ROLL_ROOT_A })
    const reqB = beaconRequest({ epoch: vectorEpoch, scope: { domain: DOMAIN, topic: 'gov/beacon', program: PROGRAM }, context: ROLL_ROOT_B })
    const lidA = labelId(reqA)
    const lidB = labelId(reqB)
    expect(hx(lidA)).not.toBe(hx(lidB))

    const seeds = [0, 1, 2, 3].map(rank => new Uint8Array(32).fill(rank + 10))
    const opened = openedDigest(seeds)
    const rowA: Rows['label'] = { kind: 'named', eid: vectorEpoch.eid, pkid: new Uint8Array(32).fill(2), cas: `cas:sha256-${'a'.repeat(64)}`, open: opened }
    const state = makeMockState(lidA, { epoch: readyEpochRow, label: rowA, settled: seeds })

    // Asking for reqA with expectedContext = ROLL_ROOT_B fails immediately with scope-mismatch
    await expect(beacon(DOMAIN, vectorEpoch, {
      state,
      target: { kind: 'named', request: reqA },
      expectedContext: ROLL_ROOT_B,
      closedThroughMs: epochEndMs(vectorEpoch),
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'scope-mismatch' })

    // Asking for reqB against state that only opened reqA fails with label-missing
    await expect(beacon(DOMAIN, vectorEpoch, {
      state,
      target: { kind: 'named', request: reqB },
      expectedContext: ROLL_ROOT_B,
      closedThroughMs: epochEndMs(vectorEpoch),
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'label-missing' })

    // Request bound to another domain is refused
    await expect(beacon(OTHER_DOMAIN, vectorEpoch, {
      state,
      target: { kind: 'named', request: reqA },
      closedThroughMs: epochEndMs(vectorEpoch),
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'scope-mismatch' })

    // Request bound to another epoch eid is refused
    const wrongEidReq = { ...reqA, eid: new Uint8Array(32).fill(5) }
    await expect(beacon(DOMAIN, vectorEpoch, {
      state,
      target: { kind: 'named', request: wrongEidReq },
      closedThroughMs: epochEndMs(vectorEpoch),
    })).rejects.toMatchObject({ name: 'HeBeaconError', reason: 'epoch-mismatch' })
  })

  it('propagates StateMovedError when the finalized cut advances mid-read', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    let calls = 0
    const moving: FinalQueries = {
      async queryFinal(_topic, input) {
        calls++
        if (calls === 1) {
          return { kind: 'final', value: encodeCanonicalCbor(null), cut: { throughMs: 1000, sequence: { height: 1, head: 'a' } } }
        }
        if (calls === 2 && input.name === 'he/read/1') {
          return { kind: 'final', value: encode(ROWS.epoch, readyEpochRow), cut: { throughMs: 1000, sequence: { height: 1, head: 'a' } } }
        }
        // Cut moved before subsequent read
        return { kind: 'final', value: new Uint8Array(), cut: { throughMs: 2000, sequence: { height: 2, head: 'b' } } }
      },
    }
    const cut = (await finalState(moving, 'he'))!
    await expect(cut.he.beacon(DOMAIN, vectorEpoch, { target: { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } }))
      .rejects.toThrow(StateMovedError)
  })

  it('refuses malformed inputs and out-of-range windows or epochs', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    const state = makeMockState(at.lid, {})

    expect(() => deriveBeacon(new Uint8Array(31), vectorEpoch.eid, at.lid, new Uint8Array(32))).toThrow(HeFormatError)
    expect(() => beaconLabel(DOMAIN, -1n)).toThrow(HeFormatError)
    expect(() => beaconWindow(vectorEpoch, DOMAIN, 7)).toThrow(HeFormatError) // 7 does not divide DAY_MS
    expect(() => beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: vectorEpoch.startDay - 1n, window: 0 })).toThrow(RangeError)
    expect(() => beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: vectorEpoch.startDay + BigInt(vectorEpoch.days), window: 0 })).toThrow(RangeError)
    expect(() => beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: vectorEpoch.startDay, window: DAY_MS / w.window_ms })).toThrow(HeFormatError)
    expect(() => beaconWindow(vectorEpoch, DOMAIN, w.window_ms, -1n)).toThrow(RangeError)
    await expect(beacon(DOMAIN, vectorEpoch, { state, target: { kind: 'window', windowMs: w.window_ms, day: vectorEpoch.startDay } }))
      .rejects.toThrow(HeFormatError)
  })
})

describe('epoch beacon derivation and uniqueness', () => {
  it('matches he.wasm BLAKE3 tags byte-for-byte', () => {
    const lid = un(vectors.windows.lids[vectors.windows.window]!)
    const opened = un(vectors.windows.opened)
    const viaTs = deriveBeacon(DOMAIN, vectorEpoch.eid, lid, opened)
    const viaWasm = he.wasm.bytes('hash', { tag: 'beacon', x: concatBytes(DOMAIN, vectorEpoch.eid, lid, opened) })
    expect(hx(viaTs)).toBe(hx(viaWasm))

    const lblTs = beaconLabel(DOMAIN, vectorEpoch, ROLL_ROOT_A)
    const lblWasm = he.wasm.bytes('hash', { tag: 'beacon-label', x: concatBytes(DOMAIN, le(vectorEpoch.number, 8), ROLL_ROOT_A) })
    expect(hx(lblTs)).toBe(hx(lblWasm))
  })

  it('defaults beaconWindow to the closing window of the epoch', () => {
    const closing = beaconWindow(vectorEpoch, DOMAIN, DAY_MS / 4)
    expect(closing.day).toBe(vectorEpoch.startDay + BigInt(vectorEpoch.days) - 1n)
    expect(closing.window).toBe(3)
    expect(windowEndMs(closing)).toBe(epochEndMs(vectorEpoch))

    const w = vectors.windows
    const explicit = he.beaconWindow(vectorEpoch, DOMAIN, w.window_ms, BigInt(w.time_ms))
    expect(explicit).toEqual(he.windowOf(vectorEpoch, DOMAIN, w.window_ms, BigInt(w.time_ms)))
  })

  it('produces the exact same beacon from any n - f honest seats regardless of ordering or f corrupt shares', async () => {
    const w = vectors.windows
    const at = beaconWindow(vectorEpoch, DOMAIN, w.window_ms, { day: BigInt(w.day), window: w.window })
    const closesAt = windowEndMs(at)
    const honestReveals = seats.map(seat => seat.reveal([{ lid: at.lid }]))
    const expectedSeeds = w.window_seeds.map(of => un(of[w.window]!))
    const expectedOpened = un(w.opened)

    const baseline = beaconFromSeeds({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, seeds: expectedSeeds, expectedOpened, closesAtMs: closesAt, closedThroughMs: closesAt })
    expect(hx(baseline.opened)).toBe(w.opened)
    expect(baseline.value).toHaveLength(32)

    // Every choice of 1 offline seat (remaining 3 honest seats => >= f+1 = 2 per subset) yields the exact same beacon, in any order
    for (let dropped = 0; dropped < 4; dropped++) {
      const subset = honestReveals.filter((_, i) => i !== dropped)
      const forward = settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, reveals: subset, expectedOpened, closesAtMs: closesAt, closedThroughMs: closesAt })
      const reversed = settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, reveals: [...subset].reverse(), expectedOpened, closesAtMs: closesAt, closedThroughMs: closesAt })
      expect(hx(forward.value)).toBe(hx(baseline.value))
      expect(hx(reversed.value)).toBe(hx(baseline.value))
    }

    // With f = 1 corrupt seat posting forged seeds before, between, or after the 3 honest seats, the beacon is completely unchanged
    for (let corrupt = 0; corrupt < 4; corrupt++) {
      const forged: HeReveal = {
        seat: corrupt,
        labels: [[at.lid, seats[corrupt]!.ranks.map(rank => [rank, new Uint8Array(32).fill(0xde ^ rank)] as const)]],
      }
      const others = honestReveals.filter((_, i) => i !== corrupt)
      for (const order of [[forged, ...others], [others[0]!, forged, others[1]!, others[2]!], [...others, forged]]) {
        const settled = settleBeaconReveals({ domain: DOMAIN, epoch: vectorEpoch, lid: at.lid, reveals: order, expectedOpened, closesAtMs: closesAt, closedThroughMs: closesAt })
        expect(hx(settled.value)).toBe(hx(baseline.value))
      }
    }

    // Parity across beacon(), state.beacon(), he.beacon(), and beaconFromLabelRow() (ShownPart path)
    const row: Rows['label'] = {
      kind: 'window',
      eid: vectorEpoch.eid,
      domain: DOMAIN,
      day: at.day,
      window: at.window,
      windowMs: at.windowMs,
      endsMs: closesAt,
      open: expectedOpened,
    }
    const state = makeMockState(at.lid, { epoch: readyEpochRow, label: row, settled: expectedSeeds })
    const target = { kind: 'window', windowMs: at.windowMs, day: at.day, window: at.window } as const
    const viaFn = await beacon(DOMAIN, vectorEpoch, { state, target, closedThroughMs: closesAt })
    const viaState = await state.beacon(DOMAIN, vectorEpoch, { target, closedThroughMs: closesAt })
    const viaHe = await he.beacon(DOMAIN, vectorEpoch, { state, target, closedThroughMs: closesAt })
    const viaRow = beaconFromLabelRow(DOMAIN, vectorEpoch, at.lid, row, { closedThroughMs: closesAt })

    expect(hx(viaFn.value)).toBe(hx(baseline.value))
    expect(hx(viaState.value)).toBe(hx(baseline.value))
    expect(hx(viaHe.value)).toBe(hx(baseline.value))
    expect(hx(viaRow.value)).toBe(hx(baseline.value))
    expect(hx(viaRow.opened)).toBe(hx(baseline.opened))
    expect(viaRow.seeds).toBeUndefined()
  })

  it('domain-separates beacons across domains, epochs, windows, and contexts', () => {
    const lid1 = un(vectors.windows.lids[0]!)
    const lid2 = un(vectors.windows.lids[1]!)
    const opened = un(vectors.windows.opened)
    const otherEid = new Uint8Array(32).fill(0x55)

    const a = hx(deriveBeacon(DOMAIN, vectorEpoch.eid, lid1, opened))
    const b = hx(deriveBeacon(OTHER_DOMAIN, vectorEpoch.eid, lid1, opened))
    const c = hx(deriveBeacon(DOMAIN, otherEid, lid1, opened))
    const d = hx(deriveBeacon(DOMAIN, vectorEpoch.eid, lid2, opened))
    expect(new Set([a, b, c, d]).size).toBe(4)

    const label1 = hx(beaconLabel(DOMAIN, 1n, ROLL_ROOT_A))
    const label2 = hx(beaconLabel(DOMAIN, 2n, ROLL_ROOT_A))
    const label3 = hx(beaconLabel(DOMAIN, 1n, ROLL_ROOT_B))
    const label4 = hx(beaconLabel(OTHER_DOMAIN, 1n, ROLL_ROOT_A))
    expect(new Set([label1, label2, label3, label4]).size).toBe(4)
  })

  it('exposes the cryptographic review and R1 keyholder election gate status', () => {
    expect(HE_CRYPTO_REVIEW_STATUS.reviewed).toBe(false)
    expect(HE_CRYPTO_REVIEW_STATUS.keyholderSelection).toBe('governance-configured')
    expect(HE_CRYPTO_REVIEW_STATUS.openRisks).toContain('R1')
  })
})
