/** A private topic, followed from outside by its proofs: whoever does that comes to what the log has, or to nothing (docs/PRIVATE_STATE.md). */
import { describe, expect, it } from 'vitest'
import { checkPrivateHistory, type PrivateRules, type PrivateStep } from './private-history.js'
import { advanceInput, privateHead, privateNote, privateNoteOwner, spendInput } from './private-state.js'
import { amount, ANN, BEN, checkSealed, h, LOG, type SealedStandIn, topicOf } from './private-state-fixture.js'
import { PRIVATE_BALANCE_REF, PRIVATE_NOTES_REF } from './sealed-programs.generated.js'

describe('the history of a private topic', () => {
  it('leads from the first commitment to the log\'s, one proof after the other', async () => {
    const left = [100n, 70n, 65n, 5n], from = { head: privateHead(h(1), amount(left[0]!)) }, t = await topicOf('private-balance', from), steps: PrivateStep<SealedStandIn>[] = []
    for (const [i, author] of [ANN, BEN, ANN].entries()) {
      const says = { to: `shop ${i}` }, { proof, sealed } = await t.prove(advanceInput({ key: h(i + 1), state: amount(left[i]!), nextKey: h(i + 2), asks: amount(left[i]! - left[i + 1]!) }), { author, says })
      expect(await t.send('advance', { proof, says }, author)).toBe('ok')
      steps.push({ does: 'advance', author, says, proof: sealed })
    }
    const rules: PrivateRules = { program: PRIVATE_BALANCE_REF }, check = (o: Partial<Parameters<typeof checkPrivateHistory<SealedStandIn>>[0]> = {}) => checkPrivateHistory({ log: LOG, topic: 'purse', rules, from, steps, ...o }, checkSealed)
    expect(await check()).toEqual({ now: { head: t.state().head }, says: [{ taken: '30' }, { taken: '5' }, { taken: '60' }], unproven: 0 })
    expect((await check({ steps: [] })).now).toEqual(from)
    // A step that is left out, comes twice or too early, or a start that wasn't
    for (const others of [[steps[0]!, steps[2]!], [steps[0]!, ...steps], [steps[1]!, steps[0]!]]) await expect(check({ steps: others })).rejects.toThrow('PRIVATE_HISTORY_BROKEN')
    await expect(check({ from: { head: privateHead(h(1), amount(1000n)) } })).rejects.toThrow('PRIVATE_HISTORY_BROKEN: step 0')
    // Another author, other words, another program, topic or log
    await expect(check({ steps: [{ ...steps[0]!, author: BEN }] })).rejects.toThrow('PRIVATE_HISTORY_WORDS: step 0')
    await expect(check({ steps: [{ does: 'advance', author: ANN, proof: (steps[0] as { proof: SealedStandIn }).proof }] })).rejects.toThrow('PRIVATE_HISTORY_WORDS: step 0')
    await expect(check({ rules: { program: PRIVATE_NOTES_REF } })).rejects.toThrow('PRIVATE_HISTORY_PROGRAM: step 0')
    for (const at of [{ topic: 'other' }, { log: h(5) }]) await expect(check(at)).rejects.toThrow('WASI_PROCESS_PURPOSE_MISMATCH')
    // A run that was refused proves no step
    const too = await t.prove(advanceInput({ key: h(4), state: amount(5n), nextKey: h(5), asks: amount(6n) }))
    await expect(check({ steps: [...steps, { does: 'advance', author: ANN, proof: too.sealed }] })).rejects.toThrow('PRIVATE_HISTORY_REFUSED: step 3')
    await expect(check({ rules: { ...rules, code: h(1) } })).rejects.toThrow('PRIVATE_HISTORY_RULES')
  }, 60_000)

  it('has each note once, and says how many came in without a proof', async () => {
    const own = (i: number) => ({ secret: h(10 + i), key: h(20 + i), value: amount(BigInt(10 * i)) }), noteOf = (i: number) => privateNote({ ...own(i), owner: privateNoteOwner(own(i).secret) })
    const notes = [1, 2, 3].map(noteOf), t = await topicOf('private-notes', {})
    expect(await t.send('add', { notes })).toBe('ok')
    const spend = (key: string) => t.prove(spendInput({ notes, spends: [{ ...own(3), place: 2 }], makes: [{ key, owner: privateNoteOwner(h(40)), value: amount(30n) }], asks: amount(0n) }))
    const one = await spend(h(50)), again = await spend(h(51)), step = (proof: SealedStandIn): PrivateStep<SealedStandIn> => ({ does: 'spend', author: ANN, proof })
    expect([await t.send('spend', { proof: one.proof }), await t.send('spend', { proof: again.proof })]).toEqual(['ok', 'private-state:spent'])
    const check = (steps: PrivateStep<SealedStandIn>[]) => checkPrivateHistory({ log: LOG, topic: 'purse', rules: { program: PRIVATE_NOTES_REF }, from: { notes: [] }, steps }, checkSealed)
    const add: PrivateStep<SealedStandIn> = { does: 'add', author: ANN, notes }, { now, unproven } = await check([add, step(one.sealed)])
    expect([(now as { notes: number }).notes, (t.state().tree as { count: number }).count, unproven]).toEqual([4, 4, 3])
    await expect(check([add, step(one.sealed), step(again.sealed)])).rejects.toThrow('PRIVATE_HISTORY_SPENT: step 2')
    await expect(check([step(one.sealed)])).rejects.toThrow('PRIVATE_HISTORY_BROKEN: step 0')
  }, 60_000)
})
