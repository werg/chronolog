import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { NO_STEP } from '@chronolog/canonical'
import { bytesToHex } from '@chronolog/protocol'
import { testSigningKeys, ref } from '../../../test/interpretation-fixtures.js'
import { ProtocolStepJournal, type SignedThere, type SigningPlace } from './protocol-step-journal.js'

async function openJournal() {
  const store = new MemoryBytesStore()
  const signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey())
  const options = { store, logId: ref(4), signer, owner: 'first' }
  const journal = await ProtocolStepJournal.open({ ...options, create: true })
  return { journal, contract: ref(5), reopen: () => ProtocolStepJournal.open({ ...options, owner: 'next' }) }
}

describe('fenced append/delta protocol journal', () => {
  it('recovers checkpoints plus bounded deltas and fences old writers without rewriting large history per step', async () => {
    const store = new MemoryBytesStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(1), signer, owner: 'first' }
    const journal = await ProtocolStepJournal.open({ ...options, create: true }), contract = ref(2)
    let state = await journal.initializeCore(contract, { revision: 0, entries: ['x'.repeat(100_000)], outbox: [] })
    for (let revision = 1; revision <= 130; revision++) {
      state = await journal.persistCore(contract, state, { format: 'chronolog-consensus-persistence/v2', expectedRevision: revision - 1, revision,
        delta: { format: 'chronolog-consensus-delta/v1', fields: { revision: { kind: 'set', value: revision } } } })
    }
    const keys = await store.keys(), coreKeys = keys.filter(key => key.includes('/core/'))
    expect(coreKeys.length).toBeLessThan(65)
    const large = (await store.entries()).filter(entry => entry.value.length > 50_000)
    expect(large).toHaveLength(1)
    const recovered = await ProtocolStepJournal.open({ ...options, owner: 'next' })
    expect(await recovered.recoverCore(contract)).toEqual(state)
    await expect(journal.write([{ key: 'stale', value: true }])).rejects.toThrow('CONSENSUS_FENCED')
    expect(await recovered.get('stale')).toBeNull()
    await recovered.assertCurrent()
  })
  it('treats a lost strict ACK as recovery-required and retains the actually committed transition', async () => {
    class LostAckStore extends MemoryBytesStore {
      armed = false
      override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>) {
        const result = await super.conditionalBatch(...args)
        if (result && this.armed) { this.armed = false; throw new Error('test:lost-ack') }
        return result
      }
    }
    const store = new LostAckStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(3), signer, owner: 'first' }
    const journal = await ProtocolStepJournal.open({ ...options, create: true })
    store.armed = true
    await expect(journal.write([{ key: 'signed-intent', value: { id: ref(9), signature: null } }])).rejects.toThrow('test:lost-ack')
    await expect(journal.assertCurrent()).rejects.toThrow('RECOVERY_REQUIRED')
    const next = await ProtocolStepJournal.open({ ...options, owner: 'recovered' })
    expect(await next.get('signed-intent')).toEqual({ id: ref(9), signature: null })
  })
  it('refuses a stale delta even when it matches a stale caller snapshot', async () => {
    const { journal, contract, reopen } = await openJournal()
    const before = await journal.initializeCore(contract, { revision: 0, vote: null })
    const voteFor = (vote: string) => ({
      format: 'chronolog-consensus-persistence/v2', expectedRevision: 0, revision: 1,
      delta: { format: 'chronolog-consensus-delta/v1', fields: {
        revision: { kind: 'set', value: 1 }, vote: { kind: 'set', value: vote },
      } },
    })
    await journal.persistCore(contract, before, voteFor('first'))
    await expect(journal.persistCore(contract, before, voteFor('other'))).rejects.toThrow('CONSENSUS_CORE_REVISION')
    expect(await (await reopen()).recoverCore(contract)).toEqual({ revision: 1, vote: 'first' })
  })
  it('replays a splice with its exact prefix, replacement and suffix after reopening', async () => {
    const { journal, contract, reopen } = await openJournal()
    const before = await journal.initializeCore(contract, { revision: 0, entries: ['head', 'old1', 'old2', 'tail'] })
    const live = await journal.persistCore(contract, before, {
      format: 'chronolog-consensus-persistence/v2', expectedRevision: 0, revision: 1,
      delta: { format: 'chronolog-consensus-delta/v1', fields: {
        revision: { kind: 'set', value: 1 }, entries: { kind: 'splice', from: 1, remove: 2, values: ['new'] },
      } },
    })
    // Live and recovered state both use applyProtocolDelta. Check each against independent data.
    const expected = { revision: 1, entries: ['head', 'new', 'tail'] }
    const recovered = await (await reopen()).recoverCore(contract)
    expect(recovered).toEqual(expected)
    expect(live).toEqual(expected)
    expect(before.entries).toEqual(['head', 'old1', 'old2', 'tail'])
  })
})

describe('what a key signs, place by place', () => {
  const batch = (n: number, domain = 'main', step = NO_STEP): SigningPlace => ({ domain, kind: 'batch', step, n })
  const signed = (id: number, text = `signed ${id}`): SignedThere => ({ id: ref(id), bytes: new TextEncoder().encode(text) })
  const never = (): SignedThere => { throw new Error('test:signed-again') }

  it('signs once at a place, gives the same bytes again, and goes on only when the log holds them', async () => {
    const { journal, reopen } = await openJournal()
    expect(await journal.last('main', 'batch')).toBeNull()
    expect(await journal.sign(batch(1), () => signed(11))).toEqual(signed(11))
    expect(await journal.sign(batch(1), never)).toEqual(signed(11))
    await expect(journal.sign(batch(2), () => signed(12))).rejects.toThrow('CONSENSUS_PLACE_OPEN')
    // Killed before it was sent: the next process sends the very same
    const next = await reopen()
    expect(await next.last('main', 'batch')).toEqual({ step: NO_STEP, n: 1, ...signed(11), settled: false })
    await expect(journal.sign(batch(1), never)).rejects.toThrow('CONSENSUS_FENCED')
    await next.settled(batch(1), ref(11))
    await next.settled(batch(1), ref(11))
    expect(await next.last('main', 'batch')).toEqual({ step: NO_STEP, n: 1, ...signed(11), settled: true })
    expect(await next.sign(batch(2), () => signed(12))).toEqual(signed(12))
    await expect(next.sign(batch(1), never)).rejects.toThrow('CONSENSUS_PLACE_PASSED')
    // The log goes on telling of what is behind
    await next.settled(batch(1), ref(11))
  })

  it('does not sign after the log showed another one, or more than it knows of', async () => {
    const { journal, reopen } = await openJournal()
    await journal.sign(batch(1), () => signed(21))
    await expect(journal.settled(batch(1), ref(99))).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
    await expect(journal.settled(batch(3), ref(23))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    const next = await reopen()
    await expect(next.settled(batch(3), ref(23))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
  })

  it('begins anew under each step, as low as that goes back to, and never signs again under one it left', async () => {
    const { journal, reopen } = await openJournal()
    const [a, b, c] = [{ number: 1, hash: ref(91) }, { number: 2, hash: ref(92) }, { number: 1, hash: ref(93) }]
    await journal.sign(batch(4, 'main', a), () => signed(11))
    await journal.settled(batch(4, 'main', a), ref(11))
    // Nobody has the last one under the old step, and it holds up nothing
    await journal.sign(batch(5, 'main', a), () => signed(12))
    expect(await journal.sign(batch(4, 'main', b), () => signed(13))).toEqual(signed(13))
    expect(await journal.sign(batch(4, 'main', b), never)).toEqual(signed(13))
    const next = await reopen()
    expect(await next.last('main', 'batch')).toEqual({ step: b, n: 4, ...signed(13), settled: false })
    expect([await next.lastUnder('main', a), await next.lastUnder('main', b), await next.lastUnder('main', c)]).toMatchObject([{ n: 5, id: ref(12) }, { n: 4, id: ref(13) }, null])
    for (const n of [5, 6]) await expect(next.sign(batch(n, 'main', a), never)).rejects.toThrow('CONSENSUS_PLACE_PASSED')
    // What the log shows of the old step is compared all the same
    await next.settled(batch(5, 'main', a), ref(12))
    await expect(next.settled(batch(5, 'main', a), ref(99))).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
    await expect(next.settled(batch(6, 'main', a), ref(14))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    await expect(next.settled(batch(1, 'main', c), ref(15))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    // The log went over to another step in the place of the first, and so back in number
    await next.sign(batch(3, 'main', c), () => signed(16))
    await expect(next.sign(batch(5, 'main', b), never)).rejects.toThrow('CONSENSUS_PLACE_PASSED')
    expect(await next.last('main', 'batch')).toMatchObject({ step: c, n: 3 })
  })

  it('goes past what it knows only for whoever opened it with that, and only that time', async () => {
    const store = new MemoryBytesStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(6), signer, owner: 'a' }
    const journal = await ProtocolStepJournal.open({ ...options, create: true, fromLog: true })
    await journal.settled(batch(7), ref(31))
    expect(await journal.last('main', 'batch')).toEqual({ step: NO_STEP, n: 7, id: ref(31), bytes: null, settled: true })
    // What another process sent there is not here to be sent again, nor signed anew
    await expect(journal.sign(batch(7), never)).rejects.toThrow('CONSENSUS_PLACE_PASSED')
    expect(journal.takesFromLog('main', 'batch')).toBe(true)
    await journal.sign(batch(8), () => signed(32))
    // Nor under another step that the log shows
    const [first, second] = [{ number: 1, hash: ref(91) }, { number: 2, hash: ref(92) }]
    for (const [step, n] of [[first, 4], [second, 2], [first, 5]] as const) await journal.settled(batch(n, 'third', step), ref(40 + n))
    expect([await journal.lastUnder('third', first), await journal.lastUnder('third', second)]).toMatchObject([{ n: 5, id: ref(45) }, { n: 2, id: ref(42) }])
    // From here on it knows itself, so more than that comes from a copy that is running elsewhere
    expect([journal.takesFromLog('main', 'batch'), journal.takesFromLog('other', 'batch')]).toEqual([false, true])
    await expect(journal.settled(batch(9), ref(33))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    const next = await ProtocolStepJournal.open({ ...options })
    await next.settled(batch(8), ref(32))
    await expect(next.settled(batch(9), ref(33))).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
  })

  it('says that it was lost to whoever asks, and then signs no batch unless the log is said to hold all', async () => {
    const store = new MemoryBytesStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(9), signer, owner: 'a' }
    const journal = await ProtocolStepJournal.open({ ...options, create: 'lost' }), number = journal.lost
    expect(number).toMatch(/^[0-9a-f]{64}$/u)
    await expect(journal.sign(batch(1), never)).rejects.toThrow('CONSENSUS_JOURNAL_LOST')
    // An entry may go out: it is what shows the others where the loss was
    expect(await journal.sign({ domain: 'main', kind: 'entry', n: 0 }, () => signed(81))).toEqual(signed(81))
    const next = await ProtocolStepJournal.open({ ...options, fromLog: true })
    expect(next.lost).toBe(number)
    await next.sign(batch(1), () => signed(82))
    await next.settled(batch(1), ref(82))
    // Found to be an old copy afterwards, it stops: what it was told at the start was wrong
    await next.lose()
    await expect(next.sign(batch(2), never)).rejects.toThrow('CONSENSUS_JOURNAL_LOST')
    const third = await ProtocolStepJournal.open({ ...options, fromLog: true })
    expect(await third.sign(batch(2), () => signed(83))).toEqual(signed(83))
    await third.settled(batch(2), ref(83))
    // From there on it knows what it signed there, but not in another domain
    const last = await ProtocolStepJournal.open(options)
    expect(await last.sign(batch(3), () => signed(84))).toEqual(signed(84))
    await expect(last.sign(batch(1, 'other'), never)).rejects.toThrow('CONSENSUS_JOURNAL_LOST')
    // What is written goes out again after a loss, and nothing after it
    await last.lose()
    expect(last.lost).not.toBe(number)
    expect(await last.sign(batch(3), never)).toEqual(signed(84))
    await last.settled(batch(3), ref(84))
    await expect(last.sign(batch(4), never)).rejects.toThrow('CONSENSUS_JOURNAL_LOST')
  })

  it('is the journal of one key in one log', async () => {
    const [mine, other] = (await testSigningKeys(2)).map(k => bytesToHex(k.publicKey())), options = { store: new MemoryBytesStore(), logId: ref(10), signer: mine!, owner: 'a' }
    const journal = await ProtocolStepJournal.open({ ...options, create: true })
    expect([journal.isOf(ref(10), mine!), journal.isOf(ref(11), mine!), journal.isOf(ref(10), other!)]).toEqual([true, false, false])
    expect(journal.lost).toBeNull()
    await expect(ProtocolStepJournal.open({ ...options, create: 'lost' })).rejects.toThrow('CONSENSUS_SAFETY_STATE_EXISTS')
  })

  it('keeps domains and kinds apart, and asks at one place only once at a time', async () => {
    const { journal } = await openJournal()
    let signatures = 0
    const make = async (): Promise<SignedThere> => { signatures += 1; await new Promise(done => setTimeout(done, 5)); return signed(40 + signatures) }
    const both = await Promise.all([journal.sign(batch(1), make), journal.sign(batch(1), make)])
    expect(both[0]).toEqual(both[1])
    expect(signatures).toBe(1)
    // Side by side with each other and with a driver's own writes
    await Promise.all([
      journal.sign(batch(1, 'other'), () => signed(51)), journal.sign({ domain: 'main', kind: 'entry', n: 0 }, () => signed(52)),
      ...Array.from({ length: 10 }, (_, i) => journal.write([{ key: `core/${i}`, value: i }])), journal.assertCurrent(),
    ])
    expect((await journal.last('other', 'batch'))!.id).toBe(ref(51))
    expect((await journal.last('main', 'entry'))!.id).toBe(ref(52))
    expect(await journal.countPrefix('core/')).toBe(10)
  })

  it('gives out nothing whose write is in doubt', async () => {
    class LostAckStore extends MemoryBytesStore {
      armed = false
      override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>) {
        const result = await super.conditionalBatch(...args)
        if (result && this.armed) { this.armed = false; throw new Error('test:lost-ack') }
        return result
      }
    }
    const store = new LostAckStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(8), signer, owner: 'a' }
    const journal = await ProtocolStepJournal.open({ ...options, create: true })
    store.armed = true
    await expect(journal.sign(batch(1), () => signed(61))).rejects.toThrow('test:lost-ack')
    await expect(journal.sign(batch(1), () => signed(62))).rejects.toThrow('RECOVERY_REQUIRED')
    // It was written: opened again, that one is the one
    const next = await ProtocolStepJournal.open({ ...options })
    expect(await next.sign(batch(1), never)).toEqual(signed(61))
  })

  it('refuses a place, a name or a signature that is none, and stays usable', async () => {
    const { journal } = await openJournal()
    for (const place of [batch(-1), batch(1.5), batch(1, ''), batch(1, 'x'.repeat(257)), batch(1, 'main', { number: 1, hash: 'x' })]) await expect(journal.sign(place, never)).rejects.toThrow('CONSENSUS_PLACE_INVALID')
    await expect(journal.sign(batch(1), () => ({ id: 'x', bytes: new Uint8Array() }))).rejects.toThrow('CONSENSUS_PLACE_ID')
    await expect(journal.sign(batch(1), never)).rejects.toThrow('test:signed-again')
    expect(await journal.sign(batch(1), () => signed(71))).toEqual(signed(71))
  })
})
