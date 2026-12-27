/**
 * A proof that has another one in it (docs/WASI_PROCESS_PROOFS.md), for the workflow that makes the receipts and the test that reads them: `private-history` checks the real receipt of
 * the case `private-balance`, a step of a private topic that was proved by its translated program.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { bytesToHex, decodeUtf8, hexToBytes, privateStatePurpose, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from '../../materializer/src/wasi-process-proof-artifact.js'
import { type Case, FIXTURES, runScenario } from '../../materializer/src/wasi-process-proof-fixture.js'
import { openWasiProcessFields, runWasiProcessForProof, type WasiProcessRun } from '../../materializer/src/wasi-process-proof.js'
import { type FoldedRules, PRIVATE_HISTORY_READS, privateHistoryArgs, privateHistoryInput } from './private-history.js'
import { PRIVATE_BALANCE_REF } from './sealed-programs.generated.js'

export const FOLDED_SALT = new Uint8Array(32).fill(0x33)
/** `dir`: with the step's `receipt.bin`, `journal.json` and `proof.json`. Throws if the receipt isn't that of the case. */
export async function foldedCase(dir: string): Promise<{ readonly run: WasiProcessRun; readonly rules: FoldedRules; readonly purpose: Uint8Array; readonly now: string }> {
  const { scenario } = (JSON.parse(readFileSync(join(FIXTURES, 'cases.json'), 'utf8')) as Case[]).find(c => c.name === 'private-balance')!
  const step = await runScenario(scenario, hexToBytes(WASI_PROCESS_REFERENCE_IMAGE_ID)), said = JSON.parse(decodeUtf8(step.sealed!.values.stdout)) as { readonly was: string; readonly is: string }
  const { image } = JSON.parse(readFileSync(join(dir, 'proof.json'), 'utf8')) as { readonly image: string }, log = '12'.repeat(32), topic = 'purse'
  if (readFileSync(join(dir, 'journal.json'), 'utf8') !== step.journal) throw new Error('the receipt is of another run than the case')
  if (bytesToHex(sha256Sync(utf8(privateStatePurpose(log, topic)))) !== scenario.purposeHex) throw new Error('the case is a step of another topic')
  const rules: FoldedRules = { log, topic, from: said.was, program: PRIVATE_BALANCE_REF, image }, purpose = hexToBytes(scenario.purposeHex)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = new URL('../wasm/private-history.wasm', import.meta.url)
  const run = await runWasiProcessForProof({
    cas, partition: 'public', context: {}, salt: FOLDED_SALT, purpose,
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, new Uint8Array(readFileSync(module)), 'public')).hash), maxFuel: 50_000_000, maxMemoryBytes: 4 << 20 },
    inputs: {
      args: [...privateHistoryArgs(rules)], timeMs: 0, intentId: 'folded',
      stdinBase64: Buffer.from(privateHistoryInput({
        steps: [{ journal: step.journal, openings: openWasiProcessFields(hexToBytes(scenario.saltHex!), step.sealed!.values, PRIVATE_HISTORY_READS), receipt: new Uint8Array(readFileSync(join(dir, 'receipt.bin'))) }],
      })).toString('base64'),
    },
  })
  return { run, rules, purpose, now: said.is }
}
