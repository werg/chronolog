import { verifyPublicObservation } from './observation-verifier.js'
import { OBSERVATION_LIMITS, assertObservationReplayBudget } from './observation-limits.js'
import { bytesToHex, equalBytes } from '@chronolog/canonical'
import { decodeLogGenesis, type SignedOperation } from '@chronolog/protocol'
import { decodeDerivationNode, derivationInput, parseCasRef } from '@chronolog/records'
import { readReplayHistory } from './history.js'
import { createReplayCheckpoint, readReplayDerivationShape } from './replay-derivation.js'
import { joinObservationCoverage, createObservationCertificate, normalizeObservationCertificate, resolveObservationCoverage, putObservationCertificate, type ObservationCertificate, type ObservationVerifierOptions, type ReplayObservationCertificate } from './observations.js'
import { MissingDependencyError } from './quickjs-sandbox.js'

/** Any holder of replay witnesses can reconcile a union; original producers need not be online. */
export async function reconcileReplayObservations(raw: readonly ObservationCertificate[], options: ObservationVerifierOptions & {readonly support?:readonly ObservationCertificate[];readonly fuelBudget:number;readonly maxMemoryBytes:number}): Promise<ReplayObservationCertificate | null> {
  const certificates = raw.map(normalizeObservationCertificate)
  const support=[...certificates,...(options.support??[]).map(normalizeObservationCertificate)]
  if (support.some(c=>c.source!==certificates[0]?.source)) throw new Error('OBSERVATION_SOURCE_MISMATCH')
  for (const certificate of support) await verifyPublicObservation({...options,ref:await putObservationCertificate(options.cas,certificate)})
  const resolution = resolveObservationCoverage(certificates,joinObservationCoverage(support.map(c=>c.coverage)))
  if (resolution.status !== 'reconciling') return null
  const replayable=support.filter((c):c is ReplayObservationCertificate=>'replay' in c)
  const first=replayable[0]
  if (!first) throw new Error('OBSERVATION_UNION_WITNESS_UNAVAILABLE')
  const shape = await readReplayDerivationShape(options.cas,first.replay.drvRef)
  if (!shape.openContext || shape.preState !== null || shape.partition !== 'public') throw new Error('OBSERVATION_UNION_PROFILE_UNSUPPORTED')
  const entries = new Map<string, Awaited<ReturnType<typeof readReplayHistory>>[number]>()
  for (const c of replayable) {
    const other = await readReplayDerivationShape(options.cas,c.replay.drvRef)
    if (!equalBytes(shape.genesisBytes,other.genesisBytes) || other.scope !== shape.scope || !other.openContext || other.preState !== null) throw new Error('OBSERVATION_UNION_PROFILE_UNSUPPORTED')
    const node = await options.cas.get(parseCasRef(c.replay.drvRef),'public')
    if (node === null) throw new MissingDependencyError(parseCasRef(c.replay.drvRef),'cas')
    const history = derivationInput(decodeDerivationNode(node.bytes),'history')
    if (history === undefined) throw new Error('OBSERVATION_HISTORY_REQUIRED')
    for (const entry of await readReplayHistory(options.cas,history,'public',{maxBytes:OBSERVATION_LIMITS.maxHistoryBytes})) {
      const id = bytesToHex(entry.opId), previous = entries.get(id)
      // Same signed core may have multiple valid signatures. Pick deterministically from the input set.
      if (previous === undefined || bytesToHex(entry.signed.signature) < bytesToHex(previous.signed.signature)) entries.set(id,entry)
    }
  }
  if (entries.size > OBSERVATION_LIMITS.maxOperations || [...entries.values()].reduce((sum,e)=>sum+e.signed.coreBytes.length,0)>OBSERVATION_LIMITS.maxHistoryBytes) throw new Error('OBSERVATION_UNION_BUDGET_EXCEEDED')
  if (resolution.required.some(id=>!entries.has(id))) throw new Error('OBSERVATION_UNION_WITNESS_UNAVAILABLE')
  const genesis=decodeLogGenesis(shape.genesisBytes)
  const history=[...entries.values()]
  assertObservationReplayBudget(genesis,history,options.fuelBudget,options.maxMemoryBytes)
  const sandboxOptions={...options.sandboxOptions,verificationMaxFuel:genesis.limits.maxFuel}
  const checkpoint = await createReplayCheckpoint({genesis,cas:options.cas,scope:shape.scope,
    inputs:history,signedOperation:async (id):Promise<SignedOperation|null>=>entries.get(id)?.signed ?? null,
    sandboxOptions})
  return createObservationCertificate(checkpoint.derivation,certificates[0]!.projection,{...options,sandboxOptions})
}
