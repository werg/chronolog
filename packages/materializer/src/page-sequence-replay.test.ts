import { readFile } from 'node:fs/promises'
import { encodeUnsignedFactPayload, signFact, type FactTarget } from '@chronolog/kernel'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { readPageSequenceJournal, type PageSequenceProgram } from './page-sequence-proof.js'
import { replayPageSequence, type PageSequenceReplayFact } from './page-sequence-replay.js'

/**
 * The replay form against the proved statement: the checked-in page-fact fixtures
 * (proofs/sequence/page/fixtures) were proven by the pinned projection guest, so its journal is what
 * the replay module must state for the same facts and program.
 */
const fixtures = new URL('../../../proofs/sequence/page/fixtures/', import.meta.url)
interface Witness { source: string; label: string; program: string; batches: { facts: { payload: number[]; signature: number[] }[] }[] }
async function fixture() {
  const w = JSON.parse(await readFile(new URL('page-tally.json', fixtures), 'utf8')) as Witness
  const facts: PageSequenceReplayFact[] = w.batches[0]!.facts.map(f => ({ payload: Uint8Array.from(f.payload), signature: Uint8Array.from(f.signature) }))
  return { source: w.source, label: w.label, program: JSON.parse(w.program) as PageSequenceProgram, facts }
}
/** What the projection guest proved (only the first test compares against the proved journal). */
const provedJournal = async () => readPageSequenceJournal(new Uint8Array(await readFile(new URL('page-tally.journal', fixtures))))

describe('page-sequence replay', () => {
  it('states what the projection guest proved over the same facts', async () => {
    const f = await fixture()
    const replayed = await replayPageSequence(f)
    const proved = await provedJournal()
    expect(replayed.output).toEqual(JSON.parse(await readFile(new URL('page-tally.expected.json', fixtures), 'utf8')))
    expect(replayed.output).toEqual(proved.output)
    expect(replayed.coverage).toEqual(proved.coverage)
    expect(replayed.program).toEqual(proved.program)
  })

  it('checks every signature itself, refusing a changed one', async () => {
    const f = await fixture()
    const signature = Uint8Array.from(f.facts[0]!.signature)
    signature[7]! ^= 1
    await expect(replayPageSequence({ ...f, facts: [{ ...f.facts[0]!, signature }, ...f.facts.slice(1)] })).rejects.toThrow('PAGE_SEQUENCE_REPLAY_REFUSED:invalid_signature')
  })

  it('refuses facts of another log or label', async () => {
    const f = await fixture()
    await expect(replayPageSequence({ ...f, source: '00'.repeat(32) })).rejects.toThrow('PAGE_SEQUENCE_REPLAY_REFUSED:source_mismatch')
    await expect(replayPageSequence({ ...f, label: 'public' })).rejects.toThrow('PAGE_SEQUENCE_REPLAY_REFUSED:label_mismatch')
  })

  it('runs only the pinned module', async () => {
    const f = await fixture()
    await expect(replayPageSequence(f, { wasm: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]) })).rejects.toThrow('PAGE_SEQUENCE_REPLAY_PROGRAM_MISMATCH')
    const pinned = new Uint8Array(await readFile(new URL('../wasm/page-replay.wasm', import.meta.url)))
    expect((await replayPageSequence(f, { wasm: pinned })).output).toEqual(JSON.parse(await readFile(new URL('page-tally.expected.json', fixtures), 'utf8')))
  })

  it('takes facts targeting the family this log is the root of, and no other family', async () => {
    const seed = new Uint8Array(32).fill(5)
    const source = 'ab'.repeat(32)
    const fact = (target: FactTarget, choice: string, i: number): PageSequenceReplayFact => {
      const f = signFact({ v: 1, author: mldsa65PublicKeyFromSeedSync(seed), authorTime: 1000 + i, target, label: 'public', commandId: `vote-${i}`,
        parts: [{ kind: 'command', topic: 'ballots', command: 'vote', input: { choice } }] }, seed)
      return { payload: encodeUnsignedFactPayload(f), signature: f.signature }
    }
    const program: PageSequenceProgram = { profile: { kind: 'signed-updates' }, filter: { op: 'literal', value: true }, output: { kind: 'tally', key: { op: 'field', path: ['input', 'choice'] } } }
    const facts = [fact({ kind: 'log', logId: source }, 'yes', 0), fact({ kind: 'family', rootLogId: source }, 'no', 1)]
    expect((await replayPageSequence({ source, label: 'public', program, facts })).output).toEqual({ yes: 1, no: 1 })
    await expect(replayPageSequence({ source, label: 'public', program, facts: [...facts, fact({ kind: 'family', rootLogId: 'cd'.repeat(32) }, 'no', 2)] }))
      .rejects.toThrow('PAGE_SEQUENCE_REPLAY_REFUSED:source_mismatch')
  })
})
