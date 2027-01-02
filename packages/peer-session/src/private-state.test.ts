/**
 * A state that the log knows only as commitments (docs/PRIVATE_STATE.md): the programs that are proved, in sealed runs, and the program that keeps the state.
 * The one thing that is stood in for is the check of the receipt: `checker` checks all else that `zk verify` does.
 */
import { bytesToHex, concatBytes, hexToBytes } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { advanceInput, privateHead, privateNote, privateNoteMark, privateNoteOwner, spendInput } from './private-state.js'
import { amount, ANN, BEN, CHECKER, h, topicOf } from './private-state-fixture.js'
import { PRIVATE_BALANCE_REF, PRIVATE_NOTES_REF } from './sealed-programs.generated.js'

describe('a private state with one head', () => {
  const first = { key: h(1), state: amount(100n) }, takes = (n: bigint, nextKey = h(2)) => advanceInput({ ...first, nextKey, asks: amount(n) })
  const purse = () => topicOf('private-balance', { head: privateHead(first.key, first.state) })

  it('moves on by a proven run, and shows what was taken and not what is left', async () => {
    const t = await purse(), { proof, fuel } = await t.prove(takes(30n), { says: { to: 'ben' } })
    expect(fuel).toBeLessThan(1_000_000)
    expect(await t.send('advance', { proof, says: { to: 'ben' } })).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(2), amount(70n)), steps: 1, says: { taken: '30' } })
    // Once: the head is another one now
    expect(await t.send('advance', { proof, says: { to: 'ben' } })).toBe('private-state:stale')
    const next = await t.prove(advanceInput({ key: h(2), state: amount(70n), nextKey: h(3), asks: amount(70n) }))
    expect(await t.send('advance', { proof: next.proof })).toBe('ok')
    expect(t.state()).toMatchObject({ head: privateHead(h(3), amount(0n)), steps: 2 })
  }, 60_000)

  it('refuses more than there is, another start, another person, topic or words, and a proof that hides what counts', async () => {
    const t = await purse(), too = await t.prove(takes(101n)), says = { to: 'ben' }
    expect(too.why).toBe('private-balance:too_little')
    expect(await t.send('advance', { proof: too.proof })).toBe('private-state:refused')
    const richer = await t.prove(advanceInput({ key: h(1), state: amount(1000n), nextKey: h(2), asks: amount(1n) }))
    expect(await t.send('advance', { proof: richer.proof })).toBe('private-state:stale')
    const { proof } = await t.prove(takes(30n), { says })
    expect(await t.send('advance', { proof, says }, BEN)).toBe('private-state:args')
    expect(await t.send('advance', { proof, says: { to: 'cleo' } })).toBe('private-state:args')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { at: 'other' })).proof })).toBe('private-state:proof')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { opens: ['args', 'limits', 'outcome', 'stdout'] })).proof })).toBe('private-state:program')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { opens: ['args', 'limits', 'program', 'stdout'] })).proof })).toBe('private-state:refused')
    // Another program that keeps private states by other rules
    const strict = await topicOf('private-balance', { head: privateHead(first.key, first.state) }, 'purse', PRIVATE_NOTES_REF)
    expect(await strict.send('advance', { proof: (await strict.prove(takes(30n))).proof })).toBe('private-state:program')
    // The run says nothing of notes
    expect(await t.send('spend', { proof: (await t.prove(takes(30n))).proof })).toBe('private-state:program')
    expect(t.state()).toEqual({ head: privateHead(first.key, first.state) })
  }, 60_000)

  it('goes by its members only where the topic says so: each vouches with a command of their own, once, for the run that waits', async () => {
    const [x, y, z] = [h(101), h(102), h(103)], by = { members: [x, y], needs: 2 }, start = { head: privateHead(first.key, first.state) }, says = { to: 'Zoë' }
    const t = await topicOf('private-balance', start, 'purse', PRIVATE_BALANCE_REF, by), { handed: run, id } = await t.prove(takes(30n), { says })
    expect(await t.send('advance', { run, says }, BEN)).toBe('private-state:args')
    expect(await t.send('advance', { run: (await t.prove(takes(30n), { at: 'other' })).handed })).toBe('private-state:run')
    expect(await t.send('advance', { run, says })).toBe('ok')
    expect(t.state()).toMatchObject(start)
    expect(await t.send('vouch', { author: ANN, run: id }, z)).toBe('private-state:not_allowed')
    expect(await t.send('vouch', { author: ANN, run: h(9) }, x)).toBe('private-state:run')
    for (const twice of [1, 2]) expect([twice, await t.send('vouch', { author: ANN, run: id }, x), t.state().head]).toEqual([twice, 'ok', start.head])
    // Another run takes its place, and what was said of the first doesn't count for it
    const other = await t.prove(takes(40n))
    expect(await t.send('advance', { run: other.handed })).toBe('ok')
    expect(await t.send('vouch', { author: ANN, run: id }, y)).toBe('private-state:run')
    expect([await t.send('vouch', { author: ANN, run: other.id }, y), t.state().head]).toEqual(['ok', start.head])
    expect(await t.send('vouch', { author: ANN, run: other.id }, x)).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(2), amount(60n)), steps: 1, says: { taken: '40' }, waits: {}, by: [x, y] })
  }, 60_000)

  it('shows a run before its proof is there, as its author\'s word, and moves only by the proof', async () => {
    const t = await purse(), start = { head: privateHead(first.key, first.state) }, says = { to: 'ben' }
    const one = await t.prove(takes(30n), { says }), two = await t.prove(advanceInput({ key: h(2), state: amount(70n), nextKey: h(3), asks: amount(70n) }))
    expect(await t.send('advance', { run: one.handed, says }, BEN)).toBe('private-state:args')
    expect(await t.send('advance', { run: one.handed })).toBe('private-state:args')
    expect(await t.send('advance', { run: (await t.prove(takes(30n), { at: 'other' })).handed })).toBe('private-state:run')
    // The next step goes on from one that has no proof yet. Said twice is said once
    for (const made of [{ run: one.handed, says }, { run: two.handed }, { run: two.handed }]) expect(await t.send('advance', made)).toBe('ok')
    const word = (run: string, taken: string) => ({ run, does: 'advance', said: expect.objectContaining({ says: { taken } }) as unknown })
    expect(t.state()).toEqual({ ...start, unproven: { [ANN]: [word(one.id, '30'), word(two.id, '70')] } })
    expect(await t.send('advance', { proof: two.proof })).toBe('private-state:stale')
    expect(await t.send('advance', { proof: one.proof, says })).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(2), amount(70n)), steps: 1, says: { taken: '30' }, unproven: { [ANN]: [word(two.id, '70')] } })
    expect(await t.send('advance', { proof: two.proof })).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(3), amount(0n)), steps: 2, says: { taken: '70' } })
  }, 60_000)

  it('never takes a word where it wants proofs', async () => {
    const start = { head: privateHead(first.key, first.state) }, t = await purse(), { proof, handed, id } = await t.prove(takes(30n))
    expect(await t.send('advance', { run: proof })).toBe('private-state:run')
    expect(await t.send('advance', { run: handed })).toBe('ok')
    expect(t.state()).toMatchObject(start)
    expect(await t.send('vouch', { author: ANN, run: id })).toBe('private-state:unknown_command')
    for (const config of [{ members: [ANN], needs: 1, checker: CHECKER }, { members: [ANN, ANN], needs: 2 }, { members: [ANN], needs: 0 }, {}]) {
      const open = await topicOf('private-balance', start, 'purse', PRIVATE_BALANCE_REF, config)
      expect(await open.send('advance', { run: proof, proof })).toBe('private-state:config')
    }
  }, 60_000)
})

describe('private notes', () => {
  it('are never states too, whatever is in them', () => {
    const owner = privateNoteOwner(h(7)), value = amount(5n)
    expect(privateNote({ key: h(1), owner, value })).not.toBe(privateHead(h(1), concatBytes(hexToBytes(owner), value)))
  })

  const ann = h(0xa1), ben = h(0xb1), first = { key: h(1), owner: privateNoteOwner(ann), value: amount(100n) }, notes = [h(0xf1), privateNote(first), h(0xf2)]
  const mine = { secret: ann, key: first.key, value: first.value, place: 1 }

  it('change hands without a trace of which, how much, or to whom, and only once', async () => {
    const t = await topicOf('private-notes', {})
    expect(await t.send('add', { notes }, BEN)).toBe('AUTHORITY_ASK:bind@topic:purse')
    expect(await t.send('add', { notes })).toBe('ok')
    expect(await t.query({ notes: 0 })).toEqual(notes)
    const toBen = { key: h(2), owner: privateNoteOwner(ben), value: amount(60n) }, back = { key: h(3), owner: privateNoteOwner(ann), value: amount(35n) }
    const { proof, fuel } = await t.prove(spendInput({ notes, spends: [mine], makes: [toBen, back], asks: amount(5n) }))
    expect(fuel).toBeLessThan(2_000_000)
    // Others add notes while the proof is made
    expect(await t.send('add', { notes: [h(0xf3)] })).toBe('ok')
    expect(await t.send('spend', { proof })).toBe('ok')
    expect(t.state().says).toEqual({ leaves: '5' })
    const all = await t.query({ notes: 0 }) as string[]
    expect(all).toEqual([...notes, h(0xf3), privateNote(toBen), privateNote(back)])
    expect(await t.send('spend', { proof })).toBe('private-state:spent')
    // The same note once more, under the newest root and with other notes made
    const again = await t.prove(spendInput({ notes: all, spends: [mine], makes: [{ ...back, key: h(4), value: amount(100n) }], asks: amount(0n) }))
    expect(await t.send('spend', { proof: again.proof })).toBe('private-state:spent')
    // Ben spends theirs
    const ofBen = await t.prove(spendInput({ notes: all, spends: [{ secret: ben, key: toBen.key, value: toBen.value, place: 4 }], makes: [], asks: amount(60n) }), { author: BEN })
    expect(await t.send('spend', { proof: ofBen.proof }, BEN)).toBe('ok')
    expect(privateNoteMark(ben, 4)).not.toBe(privateNoteMark(ben, 3))
  }, 60_000)

  it('are not made from nothing, taken from others, or spent twice in one run', async () => {
    const t = await topicOf('private-notes', {})
    await t.send('add', { notes })
    const make = (value: bigint) => ({ key: h(2), owner: privateNoteOwner(ann), value: amount(value) })
    const why = async (o: Partial<Parameters<typeof spendInput>[0]>) => (await t.prove(spendInput({ notes, spends: [mine], makes: [], asks: amount(0n), ...o }))).why
    expect(await why({ makes: [make(101n)] })).toBe('private-notes:sum')
    expect(await why({ spends: [], makes: [make(0n)] })).toBe('private-notes:sum')
    // 100 = 2^64 - 1 + 101, if sums went round
    expect(await why({ makes: [make(2n ** 64n - 1n), make(101n)] })).toBe('private-notes:amount')
    expect(await why({ spends: [mine, mine], makes: [make(200n)] })).toBe('private-state:twice')
    expect(() => spendInput({ notes, spends: [{ ...mine, secret: ben }], makes: [], asks: amount(100n) })).toThrow('PRIVATE_STATE_NOTE')
    // Another's note with one's own secret: the way up ends elsewhere
    const input = spendInput({ notes, spends: [mine], makes: [], asks: amount(100n) })
    input[36 + 31]! ^= 1
    expect((await t.prove(input)).why).toBe('private-state:note')
    // Notes that the topic never had
    const forged = await t.prove(spendInput({ notes: [privateNote(first)], spends: [{ ...mine, place: 0 }], makes: [], asks: amount(100n) }))
    expect(forged.why).toBeNull()
    expect(await t.send('spend', { proof: forged.proof })).toBe('private-state:root')
    expect(bytesToHex(input.subarray(0, 32))).toHaveLength(64)
  }, 60_000)
})
