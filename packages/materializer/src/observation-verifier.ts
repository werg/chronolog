import { equalBytes } from '@chronolog/canonical'
import { createDeviceRegistryGenesis } from './std/device-registry.js'
import { verifyObservationContributors } from './observation-contributors.js'
import { OBSERVATION_LIMITS, assertObservationReplayBudget } from './observation-limits.js'
import { normalizeObservationDisclosure, observationDisclosureId, readDisclosureComputations, disclosureVerdict } from './observation-disclosure.js'
import { readReplayCheckpoint, readReplayDerivationShape } from './replay-derivation.js'
import { canonicalJson, decodeLogGenesis, encodeLogGenesis, isSigningPublicKeyHex, type JsonValue } from '@chronolog/protocol'
import { decodeDerivationNode, derivationInput, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { readReplayHistory, readReplayHistoryIndex } from './history.js'
import { projectObservation, readObservationCertificate, verifyObservationCertificate } from './observations.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

/** Bounded public evidence verifier; identical in public logs and private-log blind hosts. */
export async function verifyPublicObservation(options: {
  readonly ref: string
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes: number
  readonly sandboxOptions?: QuickJsSandboxOptions
}): Promise<JsonValue> {
  const { cas } = options
  const read = async (ref: string) => {
    const hash = parseCasRef(ref), node = await cas.get(hash, 'public')
    if (node === null) throw new MissingDependencyError(hash, 'cas')
    return node.bytes
  }
  const rootBytes = await read(options.ref)
  // Certificate and disclosure IDs use canonicalJson's 64 KiB limit. Bound
  // their untrusted encoding before allocating the decoded JSON object graph.
  if (rootBytes.byteLength > 65_536) throw new Error('OBSERVATION_BYTES_LIMIT')
  const root = JSON.parse(new TextDecoder().decode(rootBytes)) as {format?:unknown}
  if (root?.format === 'chronolog-disclosure/v1') {
    const disclosure = normalizeObservationDisclosure(root)
    if (observationDisclosureId(disclosure) !== options.ref) throw new Error('OBSERVATION_ENCODING_INVALID')
    const {computation,policy} = await readDisclosureComputations(cas,disclosure)
    const decision = disclosureVerdict(disclosure,computation,policy)
    await verifyPublicObservation({...options,ref:disclosure.computationRef})
    // Same exact verified replay; check the policy projection without replaying it a second time.
    const cache = await readReplayCheckpoint(cas,computation.replay.outputRef,'public')
    if (canonicalJson(projectObservation(cache.topics,policy.projection)) !== canonicalJson(policy.result)) throw new Error('OBSERVATION_DISCLOSURE_POLICY_MISMATCH')
    return {status:'observation-verified',id:options.ref,certificate:computation as unknown as JsonValue,disclosure:decision as unknown as JsonValue}
  }
  const certificate = await readObservationCertificate(cas, options.ref)
  if ('proof' in certificate) {
    const { verifyProofObservation } = await import('./observation-proof-verifier.js')
    await verifyProofObservation(certificate, options)
    return {status:'observation-verified',id:options.ref,certificate:certificate as unknown as JsonValue,disclosure:{target:certificate.projection.target,exportName:'device-registry',permitted:true,disclosure:'predicate'}}
  }
  const drv = decodeDerivationNode(await read(certificate.replay.drvRef))
  if (drv.profile !== 'chronolog-replay-v1' || drv.inputs.some(i => ['state', 'base', 'origin'].includes(i.name))) throw new Error('OBSERVATION_KERNEL_ANCESTRY_UNSUPPORTED')
  const genesisRef = derivationInput(drv, 'genesis'), historyRef = derivationInput(drv, 'history')
  if (genesisRef === undefined || historyRef === undefined) throw new Error('OBSERVATION_KERNEL_INPUT_INVALID')
  const shape = await readReplayDerivationShape(cas, certificate.replay.drvRef)
  if (!shape.openContext) throw new Error('OBSERVATION_KERNEL_COMPOSITION_UNSUPPORTED')
  const genesis = decodeLogGenesis(shape.genesisBytes)
  const boundedBindings = (raw: unknown): boolean => {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return true
    const config = raw as {topics?: Record<string, {fuel?: unknown}>}
    return Object.values(config.topics ?? {}).every(binding => {
      if (binding === null || typeof binding !== 'object') return true
      const fuel = binding.fuel
      return fuel === undefined || fuel === 'inherit' || (fuel !== null && typeof fuel === 'object' &&
        (fuel as {mode?:unknown}).mode === 'metered' && typeof (fuel as {max?:unknown}).max === 'number' &&
        (fuel as {max:number}).max <= genesis.limits.maxFuel)
    })
  }
  if (!boundedBindings(genesis.initialTopics.$reducers)) throw new Error('OBSERVATION_KERNEL_UNBOUNDED_FUEL')
  const index = await readReplayHistoryIndex(cas, historyRef, 'public')
  if (index.count > OBSERVATION_LIMITS.maxOperations || genesis.limits.maxMemoryBytes > options.maxMemoryBytes) throw new Error('OBSERVATION_KERNEL_BUDGET_EXCEEDED')
  // Initial consensus profile: one hop, no nested history expansion. Check actual signed bodies.
  const history = await readReplayHistory(cas, historyRef, 'public', { maxBytes: OBSERVATION_LIMITS.maxHistoryBytes })
  assertObservationReplayBudget(genesis,history,options.fuelBudget,options.maxMemoryBytes)
  if (history.some(op => op.core.visibility !== 'public' || op.core.historyInclusion !== undefined || op.core.importedFrom !== undefined ||
      op.core.updates.some(update => update.input !== null && typeof update.input === 'object' && !Array.isArray(update.input) && Object.hasOwn(update.input, 'verify')))) throw new Error('OBSERVATION_KERNEL_COMPOSITION_UNSUPPORTED')
  if (history.some(op => op.core.updates.some(update => update.topic === '$reducers' && !boundedBindings(update.input)))) throw new Error('OBSERVATION_KERNEL_UNBOUNDED_FUEL')
  const sandboxOptions={...options.sandboxOptions,verificationMaxFuel:genesis.limits.maxFuel}
  const verified = await verifyObservationCertificate(certificate, {cas,sandboxOptions})
  await verifyObservationContributors({genesis,cas,inputs:history,sandboxOptions})
  let disclosure:JsonValue | undefined
  if(certificate.projection.kind==='device-authorized') {
    const administrator=(genesis.initialTopics.$admission as {administrator?:unknown} | null)?.administrator
    if(isSigningPublicKeyHex(administrator)) {
      const fixed=await createDeviceRegistryGenesis({cas,administrator,salt:genesis.salt})
      if(equalBytes(encodeLogGenesis(genesis),encodeLogGenesis(fixed))) disclosure={target:certificate.projection.target,exportName:'device-registry',permitted:true,disclosure:'predicate'}
    }
  }
  return { status: 'observation-verified', id: verified.id, certificate: verified.certificate as unknown as JsonValue,...(disclosure===undefined?{}:{disclosure}) }
}
