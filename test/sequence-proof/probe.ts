import { createSequenceProofVerifier, sequenceSnapshotCommitment, type SequenceProgram, type SequenceProof, type SequenceAuthenticationProof } from '../../packages/materializer/src/sequence-proof.js'
import { SEQUENCE_METERED_VERIFIER_SHA256 } from '../../packages/materializer/src/sequence-proof-artifact.js'
import { FuelMeter } from '../../packages/materializer/src/wasm-sandbox.js'

interface SerializedProof { receipt: number[]; journal: number[] }
export interface ProbeInput {
  wasm: number[]
  metered: number[]
  authentication: SerializedProof
  external: SerializedProof & { signatures: NonNullable<SequenceAuthenticationProof['signatures']> }
  attribute: SerializedProof
  authorization: SerializedProof
  snapshot: SerializedProof
  unresolved: SerializedProof
  state: Record<string, Record<string, string | boolean | number | null>>
  salt: number[]
  historicalAuthority: {
    authentication: SerializedProof
    projection: SerializedProof
  }
}
function proof(p: SerializedProof): SequenceProof { return { receipt: Uint8Array.from(p.receipt), journal: Uint8Array.from(p.journal) } }
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message) }
export async function probe(input: ProbeInput, staticModule?: WebAssembly.Module) {
  const started = performance.now()
  const wasm = Uint8Array.from(input.wasm)
  const verifier = await createSequenceProofVerifier(staticModule ? undefined : wasm, staticModule ? {
    precompiledModules: { [SEQUENCE_METERED_VERIFIER_SHA256]: staticModule },
  } : {})
  const compileMs = performance.now() - started
  const authentication = proof(input.authentication)
  const attribute = proof(input.attribute), snapshot = proof(input.snapshot), authorization = proof(input.authorization)
  const query = JSON.parse(new TextDecoder().decode(attribute.journal)) as { source: string; program: SequenceProgram; coverage: string[] }
  const requirement = { source: query.source, program: query.program, coverage: query.coverage }
  const bundle = { projection: attribute, authentication: [authentication] }
  let time = performance.now()
  const cold = new FuelMeter(2_000_000), warm = new FuelMeter(2_000_000)
  assert(verifier.verify(bundle, requirement, { fuel: cold }).output === 37, 'attribute result')
  const coldMs = performance.now() - time; time = performance.now()
  assert(verifier.verify(bundle, requirement, { fuel: warm }).output === 37, 'cached result')
  const warmMs = performance.now() - time
  assert(cold.used === warm.used, 'cache changed deterministic fuel')
  const external={...proof(input.external),signatures:input.external.signatures}
  const disclosed={...bundle,authentication:[external]}
  time=performance.now()
  const externalCold=new FuelMeter(2_000_000),externalWarm=new FuelMeter(2_000_000)
  assert(verifier.verify(disclosed,requirement,{fuel:externalCold}).output===37,'external authentication result')
  const externalColdMs=performance.now()-time;time=performance.now()
  assert(verifier.verify(disclosed,requirement,{fuel:externalWarm}).output===37,'cached external result')
  const externalWarmMs=performance.now()-time
  assert(externalCold.used===externalWarm.used,'external cache changed deterministic fuel')
  const evidence = verifier.verifyEvidence(bundle, { source: requirement.source, program: requirement.program })
  assert(JSON.stringify(evidence.coverage) === JSON.stringify(query.coverage), 'valid evidence lost before coverage union')
  const authQuery = JSON.parse(new TextDecoder().decode(authorization.journal)) as typeof query
  assert(verifier.verify({ projection: authorization, authentication: [authentication] }, { ...requirement, program: authQuery.program }).output === true, 'private aggregate threshold')
  const snapQuery = JSON.parse(new TextDecoder().decode(snapshot.journal)) as typeof query
  const snap = verifier.verify({ projection: snapshot, authentication: [authentication] }, { ...requirement, program: snapQuery.program })
  const commitment = sequenceSnapshotCommitment({ source: snap.source, coverage: snap.coverage, state: input.state, salt: Uint8Array.from(input.salt) })
  assert(typeof snap.output === 'object' && snap.output !== null && snap.output.commitment === commitment, 'snapshot differs from independent replay')
  assert(sequenceSnapshotCommitment({ source: snap.source, coverage: snap.coverage, state: {}, salt: Uint8Array.from(input.salt) }) !== commitment, 'forged snapshot accepted')
  let rejected = 0
  const reject = (run: () => unknown) => { let failed = false; try { run() } catch { failed = true }; assert(failed, 'invalid proof accepted'); rejected++ }
  // These run after warming the cache. None may inherit the valid table's verdict.
  reject(()=>verifier.verify({...bundle,authentication:[proof(input.external)]},requirement))
  reject(()=>verifier.verify({...bundle,authentication:[{...authentication,signatures:external.signatures}]},requirement))
  reject(()=>verifier.verify({...bundle,authentication:[{...external,signatures:[]}]},requirement))
  reject(()=>verifier.verify({...bundle,authentication:[{...external,signatures:[...external.signatures,...external.signatures]}]},requirement))
  for(const key of ['publicKey','mu','signature','operationId'] as const) {
    const signatures=external.signatures.map((r,i)=>i?r:{...r,[key]:(r[key][0]==='0'?'1':'0')+r[key].slice(1)})
    reject(()=>verifier.verify({...bundle,authentication:[{...external,signatures}]},requirement))
  }
  reject(()=>verifier.verify(disclosed,requirement,{fuel:new FuelMeter(externalCold.used-1)}))
  reject(() => verifier.verify({ ...bundle, authentication: [] }, requirement))
  reject(() => verifier.verifyEvidence({ ...bundle, authentication: [] }, requirement))
  reject(() => verifier.verify({ ...bundle, authentication: [attribute] }, requirement))
  reject(() => verifier.verify({ ...bundle, authentication: [proof(input.unresolved)] }, requirement))
  reject(() => verifier.verify(bundle, { ...requirement, source: 'ff'.repeat(32) }))
  reject(() => verifier.verify(bundle, { ...requirement, coverage: [...new Set([...query.coverage, 'ff'.repeat(32)])].sort() }))
  reject(() => verifier.verify(bundle, { ...requirement, program: { ...requirement.program, output: { kind: 'any' } } }))
  reject(() => verifier.verify({ ...bundle, projection: { ...attribute, journal: Uint8Array.from([...attribute.journal, 32]) } }, requirement))
  const altered = Uint8Array.from(attribute.receipt); altered[altered.length - 1] = altered[altered.length - 1]! ^ 1
  reject(() => verifier.verify({ ...bundle, projection: { ...attribute, receipt: altered } }, requirement))
  reject(() => verifier.verify({ ...bundle, projection: { ...attribute, receipt: attribute.receipt.slice(0, 40) } }, requirement))
  reject(() => verifier.verify(bundle, requirement, { fuel: new FuelMeter(1) }))
  // These genuine receipts certify a retired endorsement-only profile. The public
  // API rejects the profile even though its historical cryptographic proof is valid.
  const historicalAuth = proof(input.historicalAuthority.authentication)
  const historicalQuery = proof(input.historicalAuthority.projection)
  const historicalStatement = JSON.parse(new TextDecoder().decode(historicalQuery.journal)) as typeof query
  reject(() => verifier.verify({ projection: historicalQuery, authentication: [historicalAuth] }, historicalStatement))
  reject(() => verifier.verify({ ...bundle, authentication: [historicalAuth] }, requirement))
  if (!staticModule) {
    const corrupt = wasm.slice(); corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1
    let failed = false; try { await createSequenceProofVerifier(corrupt) } catch { failed = true }; assert(failed, 'wrong verifier accepted'); rejected++
  }
  return { compileMs, coldMs, warmMs, fuel: cold.used, externalColdMs, externalWarmMs, externalFuel:externalCold.used, rejected, snapshot: commitment }
}
