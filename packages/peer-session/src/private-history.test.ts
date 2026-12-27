/** A private topic, followed from outside by its proofs: whoever does that comes to what the log has, or to nothing (docs/PRIVATE_STATE.md). */
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { describe, expect, it, vi } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from '../../materializer/src/wasi-process-proof-artifact.js'
import { type Case, CASES, runScenario } from '../../materializer/src/wasi-process-proof-fixture.js'
import { foldedCase } from './folded-fixture.js'
import {
  checkPrivateHistory, type FoldedRules, PRIVATE_HISTORY_READS, privateHistoryArgs, privateHistoryInput, privateHistoryWords, type PrivateRules, type PrivateStep, readPrivateHistory,
} from './private-history.js'
import { advanceInput, privateHead, privateNote, privateNoteOwner, spendInput } from './private-state.js'
import { amount, ANN, BEN, checkSealed, h, LOG, openedOf, type SealedStandIn, topicOf } from './private-state-fixture.js'
import type { RunToRead } from './run-axioms.js'
import { PRIVATE_BALANCE_REF, PRIVATE_HISTORY_REF, PRIVATE_NOTES_REF } from './sealed-programs.generated.js'
import { standInReceipt } from './sealed-stand-in.js'
import { SLICE_OUTCOMES } from './slice-stand-in.js'

vi.mock('../../materializer/src/wasi-process-verifier.js', async real => (await import('./sealed-stand-in.js')).standInVerifier(await real()))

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
    for (const at of [{ topic: 'other' }, { log: h(5) }]) await expect(check(at)).rejects.toThrow('WASI_PROCESS_PLACE_MISMATCH')
    // A run that was refused proves no step
    const too = await t.prove(advanceInput({ key: h(4), state: amount(5n), nextKey: h(5), asks: amount(6n) }))
    await expect(check({ steps: [...steps, { does: 'advance', author: ANN, proof: too.sealed }] })).rejects.toThrow('PRIVATE_HISTORY_REFUSED: step 3')
    await expect(check({ rules: { ...rules, code: h(1) } })).rejects.toThrow('PRIVATE_HISTORY_RULES')
    // Nor does a slice of a job, which could have begun in the middle of the program with whatever it was to have checked. The same run as a whole one is the next step
    const next = (slice?: Uint8Array) => t.prove(advanceInput({ key: h(4), state: amount(5n), nextKey: h(5), asks: amount(1n) }), slice === undefined ? {} : { slice })
    for (const slice of SLICE_OUTCOMES) {
      const { proof, sealed } = await next(slice)
      await expect(check({ steps: [...steps, { does: 'advance', author: ANN, proof: sealed }] })).rejects.toThrow('PRIVATE_HISTORY_REFUSED: step 3')
      expect(await t.send('advance', { proof })).toBe('private-state:refused')
    }
    expect(await t.send('advance', { proof: (await next()).proof })).toBe('ok')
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

  it('is one proof in the end, whose program checks the one before and the next steps', async () => {
    const left = [100n, 70n, 65n, 5n], from = privateHead(h(1), amount(left[0]!)), t = await topicOf('private-balance', {})
    const folds = await t.put(new Uint8Array(readFileSync(new URL('../wasm/private-history.wasm', import.meta.url))))
    expect(folds).toBe(PRIVATE_HISTORY_REF)
    const rules: FoldedRules = { log: LOG, topic: 'purse', from, program: PRIVATE_BALANCE_REF }
    const read = (run: Awaited<ReturnType<typeof t.prove>>, image?: string): RunToRead =>
      run.read(PRIVATE_HISTORY_READS, standInReceipt(run.journal, image === undefined ? undefined : hexToBytes(image)))
    const step = async (i: number, o: { at?: string; image?: string; asks?: bigint; slice?: Uint8Array } = {}) =>
      read(await t.prove(advanceInput({ key: h(i + 1), state: amount(left[i]!), nextKey: h(i + 2), asks: amount(o.asks ?? left[i]! - left[i + 1]!) }), { says: { to: i }, ...(o.at === undefined ? {} : { at: o.at }), ...(o.slice === undefined ? {} : { slice: o.slice }) }), o.image)
    const fold = (of: Parameters<typeof privateHistoryInput>[0], by = rules, module = folds) => t.prove(privateHistoryInput(of), { module, args: privateHistoryArgs(by) })
    const steps = await Promise.all([0, 1, 2].map(i => step(i)))
    const one = await fold({ steps: steps.slice(0, 1) }), two = await fold({ earlier: read(one), steps: steps.slice(1, 2) }), all = await fold({ earlier: read(two), steps: steps.slice(2) })
    expect([one.why, two.why, all.why]).toEqual([null, null, null])
    const opened = (run: typeof one) => openedOf(run.read(PRIVATE_HISTORY_READS).shown)
    const now = privateHead(h(4), amount(5n)), words = privateHistoryWords(['30', '5', '60'].map((taken, i) => ({ author: ANN, says: { to: i }, said: { taken } })))
    expect(readPrivateHistory(opened(all), rules)).toEqual({ now, steps: 3, words })
    // All at once is the same history
    expect(readPrivateHistory(opened(await fold({ steps })), rules)).toEqual({ now, steps: 3, words })
    for (const other of [{ from: h(9) }, { topic: 'other' }, { program: PRIVATE_NOTES_REF }, { own: h(9) }]) expect(() => readPrivateHistory(opened(all), { ...rules, ...other })).toThrow('PRIVATE_HISTORY_RULES')

    const why = async (...of: Parameters<typeof fold>) => (await fold(...of)).why
    // A step that is left out, comes twice, or was made for another topic, by another program or by a run that refused
    expect(await why({ earlier: read(one), steps: steps.slice(2) })).toBe('private-history:broken')
    expect(await why({ steps: [steps[0]!, steps[0]!] })).toBe('private-history:broken')
    expect(await why({ steps: [await step(0, { at: 'other' })] })).toBe('private-history:step')
    expect(await why({ steps }, { ...rules, program: PRIVATE_NOTES_REF })).toBe('private-history:step')
    expect(await why({ steps: [await step(0, { asks: 101n })] })).toBe('private-history:step')
    expect(await why({ steps }, { ...rules, code: h(1), axioms: [] })).toBe('private-history:step')
    // A slice of a job in place of a step, and in place of the history before
    for (const slice of SLICE_OUTCOMES) {
      expect(await why({ steps: [await step(0, { slice })] })).toBe('private-history:step')
      const earlier = read(await t.prove(privateHistoryInput({ steps: steps.slice(0, 1) }), { module: folds, args: privateHistoryArgs(rules), slice }))
      expect(await why({ earlier, steps: steps.slice(1) })).toBe('private-history:earlier')
    }
    // An earlier history by other rules, or a step in its place, or none that goes on
    expect(await why({ earlier: read(one), steps: steps.slice(1) }, { ...rules, from: h(9) })).toBe('private-history:earlier')
    expect(await why({ earlier: steps[0]!, steps: steps.slice(1) })).toBe('private-history:earlier')
    // With no step after it a history is what it was, and there is none without any step
    expect(readPrivateHistory(opened(await fold({ earlier: read(one), steps: [] })), rules)).toMatchObject({ now: privateHead(h(2), amount(70n)), steps: 1 })
    expect(await why({ steps: [] })).toBe('private-history:input')
    // Nothing is proved of a step or a history that has no proof, or one by another image
    await expect(fold({ steps: [{ ...steps[0]!, receipt: utf8('none') }] })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
    await expect(fold({ steps: [await step(0, { image: h(7) })] })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
    expect(await why({ steps: [await step(0, { image: h(7) })] }, { ...rules, image: h(7) })).toBe(null)
  }, 60_000)

  it('names the program that proved the parts before, so another one can\'t begin it', async () => {
    const t = await topicOf('private-balance', {}), real = new Uint8Array(readFileSync(new URL('../wasm/private-history.wasm', import.meta.url))), folds = await t.put(real)
    // The same program with a section that has no meaning: whoever could change the program could make it say anything
    const other = await t.put(new Uint8Array([...real, 0, 2, 1, 120])), from = privateHead(h(1), amount(9n)), rules: FoldedRules = { log: LOG, topic: 'purse', from, program: PRIVATE_BALANCE_REF }
    const read = (run: Awaited<ReturnType<typeof t.prove>>): RunToRead => run.read(PRIVATE_HISTORY_READS)
    const step = async (i: number) => read(await t.prove(advanceInput({ key: h(i + 1), state: amount(BigInt(9 - i)), nextKey: h(i + 2), asks: amount(1n) })))
    const fold = (of: Parameters<typeof privateHistoryInput>[0], module: string) => t.prove(privateHistoryInput(of), { module, args: privateHistoryArgs(rules) })
    const opened = (run: Awaited<ReturnType<typeof fold>>) => openedOf(run.read(PRIVATE_HISTORY_READS).shown)
    const begun = await fold({ steps: [await step(0)] }, other), next = await fold({ earlier: read(begun), steps: [await step(1)] }, folds)
    expect([begun.why, next.why]).toEqual([null, null])
    expect(() => readPrivateHistory(opened(begun), rules)).toThrow('PRIVATE_HISTORY_PROGRAM')
    expect(() => readPrivateHistory(opened(next), rules)).toThrow('PRIVATE_HISTORY_PROGRAM')
    // And it can't be hidden one step later
    expect((await fold({ earlier: read(next), steps: [await step(2)] }, folds)).why).toBe('private-history:earlier')
  }, 60_000)

  it('is proved for real by the workflow in this run (process-receipts.yml)', async () => {
    const step = await runScenario((JSON.parse(readFileSync(CASES, 'utf8')) as Case[]).find(c => c.name === 'private-balance')!.scenario, hexToBytes(WASI_PROCESS_REFERENCE_IMAGE_ID))
    const dir = ownedTempDir('folded-case-'), image = h(7), put = (receipt: Uint8Array) => {
      for (const [name, data] of [['journal.bin', step.journal], ['proof.json', JSON.stringify({ image })], ['receipt.bin', receipt]] as const) writeFileSync(join(dir, name), data)
    }
    put(standInReceipt(step.journal, hexToBytes(image)))
    const { run, rules, now } = await foldedCase(dir)
    expect(readPrivateHistory(run.fields, rules)).toMatchObject({ now, steps: 1 })
    // The prover is given the one proof that it has to make a part of this one
    expect(run.input.proofs?.map(p => [p.imageHex, p.journalHex])).toEqual([[image, bytesToHex(step.journal)]])
    put(utf8('none'))
    await expect(foldedCase(dir)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
  })
})
