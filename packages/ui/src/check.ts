/** The two checkers of a release (`Checkers` in `release.ts`) on this device, run as a log runs them. */
import { ContentAddressedStore, evaluateDerivation, MemoryBytesStore, parseCasRef, putTreeDag, putWasiProcV3Derivation, readBlobDag } from '@chronolog/peer-session/kernel'
import { putChecker, type Checkers } from './release.js'

/** `exported`: an export of Lean's, compressed (gzip). What it says if it doesn't take it is thrown. */
export async function run(checker: Uint8Array, [name, ...args]: readonly [string, ...string[]], exported: Uint8Array, spec: Uint8Array = new Uint8Array()): Promise<Uint8Array> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  // A whole export is too large for standard input, where a log has a release
  const { ref } = await putTreeDag(cas, { 'export.gz': exported }, 'public'), fn = await putChecker(cas, checker, spec)
  const asked = await putWasiProcV3Derivation(cas, { fn, inputs: { args: [name, '--in', '/pkg/in/export.gz', ...args], env: {}, packages: { in: ref } } })
  const { outputRef } = await evaluateDerivation({ drvRefOrHash: asked.ref, cas })
  const said = JSON.parse(new TextDecoder().decode((await readBlobDag(cas, parseCasRef(outputRef), 'public'))!)) as { exitCode: number; stdout: string; stderr: string; stdoutRef?: string }
  if (said.exitCode !== 0) throw new Error(said.stderr.trim())
  return said.stdoutRef === undefined ? new TextEncoder().encode(said.stdout) : (await readBlobDag(cas, parseCasRef(said.stdoutRef), 'public'))!
}
/** Whether con-ron takes the proofs. It says nothing of what they are about. */
export const second = async (checkers: Checkers, exported: Uint8Array, spec: Uint8Array): Promise<void> => { await run(checkers.second, ['lean-second', '/pkg/spec/spec.json'], exported, spec) }
/** The program of a release if both take it. What they say otherwise is what a log would say. */
export async function check(checkers: Checkers, exported: Uint8Array, spec: Uint8Array): Promise<Uint8Array> {
  const program = await run(checkers.checker, ['lean-program', 'check', '/pkg/spec/spec.json'], exported, spec)
  await second(checkers, exported, spec)
  return program
}
