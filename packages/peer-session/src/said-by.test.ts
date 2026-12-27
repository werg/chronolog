/** Everything that reads a run of somebody else takes it only if it went by the rules of today: by others the same program does something else. */
import { readFileSync } from 'node:fs'
import { expect, it, vi } from 'vitest'
import { checkPrivateHistory, type FoldedRules, PRIVATE_HISTORY_READS, privateHistoryArgs, privateHistoryInput } from './private-history.js'
import { advanceInput, privateHead } from './private-state.js'
import { amount, ANN, checkSealed, h, LOG, openedOf, topicOf } from './private-state-fixture.js'
import { RUN_AXIOMS_READS, runAxiomsArgs, runAxiomsInput } from './run-axioms.js'
import { saidBy } from './said-by.js'
import { PRIVATE_BALANCE_REF } from './sealed-programs.generated.js'

vi.mock('../../materializer/src/process-proof-verifier.js', async real => (await import('./sealed-stand-in.js')).standInVerifier(await real()))

it('a run that is right in everything but its rules counts for nobody who reads it', async () => {
  const from = { head: privateHead(h(1), amount(100n)) }, t = await topicOf('private-balance', from), wasm = (name: string) => t.put(new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url))))
  const [history, axioms] = [await wasm('private-history'), await wasm('run-axioms')], rules: FoldedRules = { log: LOG, topic: 'purse', from: from.head, program: PRIVATE_BALANCE_REF }
  const step = (by?: string) => t.prove(advanceInput({ key: h(1), state: amount(100n), nextKey: h(2), asks: amount(30n) }), by === undefined ? {} : { rules: by })
  const right = await step(), other = await step('wasi-proc-v3 chronolog-wasm-rules/v3')
  // What a sealed program says of it, what follows from its fields, and what a topic does with its proof
  const read = async (run: typeof right) => ({
    history: (await t.prove(privateHistoryInput({ steps: [run.read(PRIVATE_HISTORY_READS)] }), { module: history, args: privateHistoryArgs(rules) })).why,
    axioms: (await t.prove(runAxiomsInput(run.read(RUN_AXIOMS_READS)), { module: axioms, args: runAxiomsArgs([]) })).why,
    followed: await checkPrivateHistory({ log: LOG, topic: 'purse', rules, from, steps: [{ does: 'advance', author: ANN, proof: run.sealed }] }, checkSealed).then(({ unproven }) => unproven, (e: Error) => e.message),
    said: ((): unknown => { try { return saidBy(openedOf(run.sealed), { program: [PRIVATE_BALANCE_REF] }, why => { throw new Error(why) }) } catch (e) { return (e as Error).message } })(),
    topic: await t.send('advance', { proof: run.proof }),
  })
  expect(await read(other)).toEqual({ history: 'private-history:step', axioms: 'run-axioms:run', followed: 'PRIVATE_HISTORY_RUN_RULES: step 0', said: 'RULES', topic: 'private-state:rules' })
  expect(t.state()).toEqual(from)
  // The same run by today's rules counts for each of them. `run-axioms` reads this one too, and finds that its input is no JSON
  expect(await read(right)).toMatchObject({ history: null, axioms: 'run-axioms:json', followed: 0, said: { says: { taken: '30' } }, topic: 'ok' })
  // One that doesn't say by which rules it went is no better
  const { rules: _, ...open } = openedOf(right.sealed)
  expect(() => saidBy(open, { program: [PRIVATE_BALANCE_REF] }, why => { throw new Error(why) })).toThrow('RULES')
}, 60_000)
