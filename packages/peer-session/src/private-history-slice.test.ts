/**
 * The attempt that the outcome of a slice is made for (docs/WASM_NATIVE_JOBS.md). Somebody ran the program of a private balance up to where it has named the old balance, enlarged the new one in
 * its memory, and proved the last slice from there (`last_slice` in proofs/wasm-native/checker/examples/fixtures.rs). The proof is real and it holds, for a slice. No topic takes it for a step.
 */
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { bytesToHex, decodeUtf8, hexToBytes, runEnvironment, runFuel, type RunField, runOutcome, SLICE_RULES, stateRun, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { type Case, CASES, runScenario } from '../../materializer/src/wasi-process-proof-fixture.js'
import { putWasiProcessProof, wasiProcessProofBundle, type WasiProcessRun } from '../../materializer/src/wasi-process-proof.js'
import { privateStateRun } from './private-state.js'
import { checkPrivateHistory, verifySealedBundle } from './private-history.js'
import { PRIVATE_BALANCE_REF } from './sealed-programs.generated.js'

const LOG = '12'.repeat(32), ANN = 'aa'.repeat(32), FIXTURES = new URL('../../../proofs/wasm-native/fixtures/', import.meta.url)
const file = (name: string, of: string) => new Uint8Array(readFileSync(new URL(`${name}/${of}`, FIXTURES)))
/** What a slice is asked: the state that it goes on from, its quantum, its time and how long the job has run (both 0 here), its id (none) and the input that came with it (none). */
const sliceInput = (from: string, quantum: number) => { const out = new Uint8Array(32 + 3 * 8 + 1); out.set(hexToBytes(from)); new DataView(out.buffer).setBigUint64(32, BigInt(quantum), true); return out }

it('a private topic takes the step of a whole run, and not the last slice that somebody proved from a memory of their own', async () => {
  const { scenario } = (JSON.parse(readFileSync(CASES, 'utf8')) as Case[]).find(c => c.name === 'private-balance')!
  const run = await runScenario(scenario), salt = hexToBytes(scenario.saltHex!), { opens } = privateStateRun({ log: LOG, topic: 'purse', author: ANN })
  const slice = JSON.parse(decodeUtf8(file('private-balance-last-slice', 'slice.json'))) as { from: string; quantum: number; outcome: string; stdout: string; stderr: string; fuel: number; instructions: number }
  const was = JSON.parse(decodeUtf8(run.fields.stdout)) as { was: string; is: string }, lie = JSON.parse(slice.stdout) as { was: string; is: string }
  expect(lie.was).toBe(was.was)
  expect(lie.is).not.toBe(was.is)

  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await putBlobDag(cas, new Uint8Array(readFileSync(new URL('../wasm/private-balance.wasm', import.meta.url))), 'public')
  const check = async (fields: WasiProcessRun['fields'], bytes: Uint8Array, open: readonly RunField[] = opens) => {
    const stated = stateRun(salt, fields)
    const proof = await putWasiProcessProof(cas, { proof: bytes, run: { ...run, fields, stated }, open })
    return checkPrivateHistory({ log: LOG, topic: 'purse', rules: { program: PRIVATE_BALANCE_REF }, from: { head: was.was }, steps: [{ does: 'advance', author: ANN, proof: await wasiProcessProofBundle(cas, proof) }] }, verifySealedBundle)
  }
  const last = file('private-balance-last-slice', 'proof.bin'), output = { stdout: utf8(slice.stdout), stderr: utf8(slice.stderr) }
  expect((await check(run.fields, file('private-balance-hidden-run', 'proof.bin'))).now).toEqual({ head: was.is })

  // As what it is. The name that the prover proved is made here again, so nothing but the topic's rules is between the lie and the log
  const honest = {
    ...run.fields, ...output, rules: utf8(SLICE_RULES), input: sliceInput(slice.from, slice.quantum), environment: runEnvironment(0, '', scenario.env ?? {}),
    outcome: hexToBytes(slice.outcome), state: new Uint8Array(), fuel: runFuel(slice.fuel, slice.instructions),
  }
  expect(bytesToHex(stateRun(salt, honest).run)).toBe(bytesToHex(file('private-balance-last-slice', 'run.bin')))
  await expect(check(honest, last)).rejects.toThrow('WASI_PROCESS_RULES_MISMATCH')
  // As a run by the usual rules with all else that the slice says, as one that exits, and as the whole run with another output
  await expect(check({ ...honest, rules: run.fields.rules }, last)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  await expect(check({ ...honest, rules: run.fields.rules, outcome: runOutcome('exit') }, last)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  await expect(check({ ...run.fields, ...output }, last)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  // And if the checker itself did take it, the topic still wouldn't
  const believed = (fields: WasiProcessRun['fields']) => checkPrivateHistory({ log: LOG, topic: 'purse', rules: { program: PRIVATE_BALANCE_REF }, from: { head: was.was }, steps: [{ does: 'advance', author: ANN, proof: fields }] },
    opened => Promise.resolve({ opened }))
  expect((await believed(run.fields)).now).toEqual({ head: was.is })
  await expect(believed(honest)).rejects.toThrow('PRIVATE_HISTORY_RUN_RULES: step 0')
  await expect(believed({ ...honest, rules: run.fields.rules })).rejects.toThrow('PRIVATE_HISTORY_REFUSED: step 0')
}, 240_000)
