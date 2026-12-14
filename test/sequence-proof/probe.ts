import { concatBytes, utf8 } from '@chronolog/canonical'
import { mldsa65Representative } from '@chronolog/crypto'
import { decodeKernelCbor } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { pageSnapshotCommitment, readPageSequenceJournal, verifyPageSequenceProof, type PageBatchAuthentication, type PageSequenceProgram, type SequenceProof } from '../../packages/materializer/src/page-sequence-proof.js'
import { SEQUENCE_METERED_VERIFIER_SHA256 } from '../../packages/materializer/src/sequence-proof-artifact.js'
import { FuelMeter } from '../../packages/materializer/src/wasm-sandbox.js'

/**
 * Cross-runtime qualification of the committed page receipts (proofs/sequence/page/fixtures): the
 * same verdicts, fuel and refusals in Node, a static metered module, Chromium and workerd.
 */
interface SerializedProof { receipt: number[]; journal: number[] }
interface Requirement { source: string; label: string; program: PageSequenceProgram }
export interface ProbeInput {
  wasm: number[]
  authentication: SerializedProof
  other: SerializedProof
  tally: SerializedProof
  sum: SerializedProof
  authorization: SerializedProof
  snapshot: SerializedProof
  unresolved: SerializedProof
  /** The authenticated batch's signed facts (page-tally.json), for the disclosed-rows path. */
  facts: { payload: number[]; signature: number[] }[]
  requirements: { tally: Requirement; sum: Requirement; authorization: Requirement; snapshot: Requirement }
  expected: { tally: JsonValue; sum: number; authorization: boolean; state: JsonValue; snapshotSalt: number[] }
}
const proof = (p: SerializedProof): SequenceProof => ({ receipt: Uint8Array.from(p.receipt), journal: Uint8Array.from(p.journal) })
const hex = (bytes: Uint8Array) => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message) }

export async function probe(input: ProbeInput, staticModule?: WebAssembly.Module) {
  const wasm = Uint8Array.from(input.wasm)
  const options = staticModule ? { precompiledModules: { [SEQUENCE_METERED_VERIFIER_SHA256]: staticModule } } : { wasm }
  const verify = (bundle: { projection: SequenceProof; authentication: readonly PageBatchAuthentication[] }, requirement: Requirement, fuel = new FuelMeter(2_000_000)) =>
    verifyPageSequenceProof(bundle, requirement, { ...options, fuel })
  const authentication = proof(input.authentication), tally = proof(input.tally)
  const bundle = { projection: tally, authentication: [authentication] }
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
  let time = performance.now()
  const cold = new FuelMeter(2_000_000), warm = new FuelMeter(2_000_000)
  assert(same((await verify(bundle, input.requirements.tally, cold)).output, input.expected.tally), 'tally result')
  const coldMs = performance.now() - time; time = performance.now()
  assert(same((await verify(bundle, input.requirements.tally, warm)).output, input.expected.tally), 'cached tally result')
  const warmMs = performance.now() - time
  assert(cold.used === warm.used, 'cache changed deterministic fuel')
  // Disclosed signature rows stand in for the authentication receipt
  const signatures = input.facts.map(f => {
    const payload = Uint8Array.from(f.payload)
    const author = (decodeKernelCbor(payload) as { author: Uint8Array }).author
    return { publicKey: hex(author), mu: hex(mldsa65Representative(author, concatBytes(utf8('chronolog/fact/v1'), payload))), signature: hex(Uint8Array.from(f.signature)) }
  })
  const commitment = readPageSequenceJournal(tally.journal).authentication[0]!.commitment
  const disclosed = { projection: tally, authentication: [{ commitment, signatures }] }
  time = performance.now()
  const disclosedCold = new FuelMeter(2_000_000), disclosedWarm = new FuelMeter(2_000_000)
  assert(same((await verify(disclosed, input.requirements.tally, disclosedCold)).output, input.expected.tally), 'disclosed-rows result')
  const disclosedColdMs = performance.now() - time; time = performance.now()
  assert(same((await verify(disclosed, input.requirements.tally, disclosedWarm)).output, input.expected.tally), 'cached disclosed-rows result')
  const disclosedWarmMs = performance.now() - time
  assert(disclosedCold.used === disclosedWarm.used, 'disclosed-rows cache changed deterministic fuel')
  const records = (name: 'sum' | 'authorization' | 'snapshot') => verify({ projection: proof(input[name]), authentication: [authentication] }, input.requirements[name])
  assert((await records('sum')).output === input.expected.sum, 'private records sum')
  assert((await records('authorization')).output === input.expected.authorization, 'private threshold')
  const snap = await records('snapshot')
  const salt = Uint8Array.from(input.expected.snapshotSalt)
  const opening = pageSnapshotCommitment({ source: snap.source, coverage: snap.coverage, state: input.expected.state, salt })
  assert(same(snap.output, { commitment: opening }), 'snapshot differs from the page\'s records fold')
  assert(pageSnapshotCommitment({ source: snap.source, coverage: snap.coverage, state: {}, salt }) !== opening, 'forged snapshot accepted')
  let rejected = 0
  const reject = async (run: () => Promise<unknown>) => { let failed = false; try { await run() } catch { failed = true }; assert(failed, 'invalid proof accepted'); rejected++ }
  // These run after warming the cache. None may inherit a valid verdict.
  const req = input.requirements.tally
  await reject(() => verify({ ...bundle, authentication: [proof(input.unresolved)] }, req))
  await reject(() => verify({ ...bundle, authentication: [proof(input.other)] }, req))
  await reject(() => verify({ ...bundle, authentication: [tally] }, req))
  await reject(() => verify({ ...bundle, authentication: [] }, req))
  await reject(() => verify({ ...bundle, authentication: [authentication, authentication] }, req))
  await reject(() => verify({ ...disclosed, authentication: [{ commitment: '00'.repeat(32), signatures }] }, req))
  await reject(() => verify({ ...disclosed, authentication: [{ commitment, signatures: signatures.slice(1) }] }, req))
  await reject(() => verify({ ...disclosed, authentication: [{ commitment, signatures: [...signatures, ...signatures] }] }, req))
  for (const key of ['publicKey', 'mu', 'signature'] as const) {
    const altered = signatures.map((r, i) => i ? r : { ...r, [key]: (r[key][0] === '0' ? '1' : '0') + r[key].slice(1) })
    await reject(() => verify({ ...disclosed, authentication: [{ commitment, signatures: altered }] }, req))
  }
  await reject(() => verify(disclosed, req, new FuelMeter(disclosedCold.used - 1)))
  await reject(() => verify(bundle, { ...req, source: 'ff'.repeat(32) }))
  await reject(() => verify(bundle, { ...req, label: 'public' }))
  await reject(() => verify(bundle, { ...req, program: { ...req.program, output: { kind: 'any' } } }))
  await reject(() => verify({ ...bundle, projection: { ...tally, journal: Uint8Array.from([...tally.journal, 32]) } }, req))
  const flipped = Uint8Array.from(tally.receipt); flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 1
  await reject(() => verify({ ...bundle, projection: { ...tally, receipt: flipped } }, req))
  await reject(() => verify({ ...bundle, projection: { ...tally, receipt: tally.receipt.slice(0, 40) } }, req))
  await reject(() => verify(bundle, req, new FuelMeter(1)))
  if (!staticModule) {
    const corrupt = wasm.slice(); corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1
    await reject(() => verifyPageSequenceProof(bundle, req, { wasm: corrupt }))
  }
  return { coldMs, warmMs, fuel: cold.used, disclosedColdMs, disclosedWarmMs, disclosedFuel: disclosedCold.used, rejected, snapshot: opening }
}
