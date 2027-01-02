import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { facetPurposeHash, govPurposeHash, installZkSeatWasm, loadZkSeat, type GovPurposeAction } from './index.js'

describe('zk-seat runtime loader resilience', () => {
  it('loads zk-seat.wasm and does not cache failed loads forever', async () => {
    // Rejecting with an invalid WASM buffer must not poison subsequent default loads
    await expect(loadZkSeat(new Uint8Array([0x3c, 0x68, 0x74, 0x6d, 0x6c]))).rejects.toThrow()
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(171)
    expect(runtime.memoryBytes()).toBeGreaterThan(0)
  })

  it('recovers when cached default load fails and later succeeds via installZkSeatWasm', async () => {
    // Pass an invalid module via installZkSeatWasm to force default load failure, then recover
    installZkSeatWasm({})
    await expect(loadZkSeat()).rejects.toThrow()
    // Reset to default file loader and verify cachedRuntime was cleared on rejection
    installZkSeatWasm(null as unknown as WebAssembly.Module)
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(171)
  })
})

describe('govPurposeHash domain separation and validation', () => {
  const payloadBytes = new Uint8Array(32).fill(0xab)
  const payloadHex = bytesToHex(payloadBytes)
  const base = {
    action: 'vote_cast' as const,
    govLogId: 'gov-log-main',
    roundId: 'round-2027-01',
    payloadHash: payloadHex,
    ballotSeq: 1,
  }

  it('produces identical 32-byte digests for equivalent hex and Uint8Array payloadHash inputs', () => {
    const fromHex = govPurposeHash(base)
    const fromBytes = govPurposeHash({ ...base, payloadHash: payloadBytes })
    expect(fromHex).toBeInstanceOf(Uint8Array)
    expect(fromHex.length).toBe(32)
    expect(bytesToHex(fromHex)).toBe(bytesToHex(fromBytes))
  })

  it('separates every governance action, log, round, payload, ballotSeq, and facetPurposeHash', () => {
    const actions: readonly GovPurposeAction[] = [
      'vote_seal',
      'vote_cast',
      'vote_delegate',
      'endorse',
      'jury_join',
      'jury_vote',
      'veto_challenge',
    ]
    const seen = new Set(actions.map(action => bytesToHex(govPurposeHash({ ...base, action }))))
    expect(seen.size).toBe(actions.length)

    const ref = bytesToHex(govPurposeHash(base))
    expect(bytesToHex(govPurposeHash({ ...base, govLogId: 'gov-log-other' }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, roundId: 'round-2027-02' }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, payloadHash: 'cd'.repeat(32) }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, ballotSeq: 2 }))).not.toBe(ref)

    // Sequence 0 must never collide with omitted / null ballotSeq
    const seq0 = bytesToHex(govPurposeHash({ ...base, ballotSeq: 0 }))
    const seqNull = bytesToHex(govPurposeHash({ ...base, ballotSeq: null }))
    const seqOmitted = bytesToHex(govPurposeHash({
      action: base.action,
      govLogId: base.govLogId,
      roundId: base.roundId,
      payloadHash: base.payloadHash,
    }))
    expect(seqNull).toBe(seqOmitted)
    expect(seq0).not.toBe(seqNull)

    // Distinct from facetPurposeHash
    const facet = bytesToHex(facetPurposeHash({
      action: 'sign_in',
      place: base.govLogId,
      facetSlot: 0,
      devicePublicKeyHash: payloadHex,
      capsHash: payloadHex,
      seasonEndMs: 1,
      challengeNonce: base.roundId,
    }))
    expect(facet).not.toBe(ref)
  })

  it('rejects malformed actions, empty ids, bad payloadHash encodings, and invalid ballotSeq', () => {
    expect(() => govPurposeHash({ ...base, action: 'unknown' as GovPurposeAction })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, govLogId: '' })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, roundId: '' })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: 'AB'.repeat(32) })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: 'ab'.repeat(31) })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: 'not-hex' })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: new Uint8Array(31) })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: -1 })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: 1.5 })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: Number.NaN })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: Number.POSITIVE_INFINITY })).toThrow(/ZK_SEAT/)
  })
})
