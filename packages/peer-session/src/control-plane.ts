import { nativeOperationIds, type LogGenesis } from '@chronolog/protocol'
import { bytesToHex } from '@chronolog/canonical'
import {
  evaluateAdmission,
  type AdmissionDecision,
  type AdmissionEvidence,
  type PinnedFrontier,
} from '@chronolog/authority'
import type { KernelMaterializeResult, KernelOperationInput, TopicKernel } from '@chronolog/materializer'
import { inputOrder } from './session-model.js'

/** Operation facts used to apply the admission decision to a replica's local history. */
export interface AdmissionOpRef {
  readonly opId: string
  readonly author: string
  readonly authorTimestampMs: bigint
  readonly visibility: 'public' | 'encrypted'
}

const opRefs = new WeakMap<KernelOperationInput, AdmissionOpRef>()

/** The admission ref of a kernel input (memoized per input object: inputs and their order fields are immutable). */
export function admissionOpRef(input: KernelOperationInput): AdmissionOpRef {
  let ref = opRefs.get(input)
  if (ref === undefined) {
    const order = inputOrder(input)
    ref = { opId: bytesToHex(input.opId), author: bytesToHex(order.author), authorTimestampMs: order.authorTimestampMs, visibility: order.visibility }
    opRefs.set(input, ref)
  }
  return ref
}

/** Load only authenticated public bodies before native-lane classification. */
export async function loadedNativeOperationIds(genesis: LogGenesis, inputs: readonly KernelOperationInput[]): Promise<ReadonlySet<string>> {
  if (genesis.initialTopics.$outbox === undefined && genesis.initialTopics.$authority === undefined) return new Set()
  const publicInputs = inputs.filter(input => admissionOpRef(input).visibility === 'public')
  for (const input of publicInputs) await input.load?.()
  return nativeOperationIds(genesis, publicInputs)
}

export interface MaterializeControlOptions {
  readonly logId: string
  /** Kernel that folds EVERY public op; its `$admission` state judges history (`admit`). */
  readonly probe: TopicKernel
  readonly publicOps: readonly KernelOperationInput[]
  /** Locally held ops to which the public decision applies. Defaults to `publicOps`. */
  readonly admissionOps?: readonly AdmissionOpRef[]
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier: PinnedFrontier | null
  /**
   * Where the admitted control state lives when some public op is excluded:
   * - a function returning a kernel: that kernel folds the admitted public ops (full replicas keep
   *   a persistent one so the probe never rewinds back and forth),
   * - `'probe'` (default): the probe itself is refolded without the excluded ops (one-shot hosts),
   * - `'caller'`: the caller folds the admitted ops itself (a public-log replica's main kernel).
   */
  readonly admitted?: (() => TopicKernel) | 'probe' | 'caller'
  /**
   * The kernels start from an adopted frontier whose ops the caller does not hold (a blind host
   * replaying from an accepted control state): an op that may sort before it and that it does not
   * cover is parked (`history/<opId>` pending dependency) instead of rewinding (`parkBeforeFrontier`).
   */
  readonly parkBeforeFrontier?: boolean
}

export interface ControlPlaneResult {
  readonly admission: AdmissionDecision
  /** Kernel holding the admitted control state (the probe when nothing public was excluded). */
  readonly control: TopicKernel
  readonly result: KernelMaterializeResult
  /** Public ops admitted into the local view (all of `publicOps` minus `admission.excludedOpIds`). */
  readonly admittedPublicOps: readonly KernelOperationInput[]
}

/**
 * The ONE control-plane derivation shared by full replicas (`ApplicationSession`), blind hosts
 * (`replayBlindHostControl`) and hosted runners: fold every public op into the probe, evaluate the
 * log's `$admission.admit` over the ops, evidence and pinned frontier, and derive the control state
 * from the admitted public ops only. Both sides therefore agree on `$*` state even when evidence
 * excludes operations.
 */
export async function materializeControl(options: MaterializeControlOptions): Promise<ControlPlaneResult> {
  let probeOps = options.publicOps
  const nativeIds = await loadedNativeOperationIds(options.probe.genesis, options.publicOps)
  if (options.pinnedFrontier !== null && options.probe.frontierOrderLength > 0) {
    const pf = options.pinnedFrontier
    const included = new Set(pf.includedOpIds)
    probeOps = options.publicOps.filter(op => {
      const ref = admissionOpRef(op)
      return nativeIds.has(ref.opId) || !(ref.authorTimestampMs <= pf.closedThroughMs && !included.has(ref.opId))
    })
  }
  const park = options.parkBeforeFrontier === true ? { parkBeforeFrontier: true } : {}
  const probeResult = await options.probe.materialize(probeOps, park)
  const publicRefs = options.publicOps.map(admissionOpRef)
  const admission = await evaluateAdmission({
    logId: options.logId,
    unfilteredOpIds: nativeIds,
    ops: options.admissionOps ?? publicRefs,
    policyOps: publicRefs,
    evidence: options.evidence,
    pinnedFrontier: options.pinnedFrontier,
    evaluator: options.probe.createAdmissionEvaluator(),
  })
  const admittedPublicOps = admission.excludedOpIds.size === 0
    ? probeOps
    : probeOps.filter(op => !admission.excludedOpIds.has(bytesToHex(op.opId)))
  if (admittedPublicOps.length === probeOps.length || options.admitted === 'caller') {
    return { admission, control: options.probe, result: probeResult, admittedPublicOps }
  }
  const control = typeof options.admitted === 'function' ? options.admitted() : options.probe
  const result = await control.materialize(admittedPublicOps, park)
  return { admission, control, result, admittedPublicOps }
}

/** Inputs of the finalized view: only ops the admission decision includes (empty when nothing is closed). */
export function finalizedInputs<T extends KernelOperationInput>(inputs: Iterable<T>, admission: AdmissionDecision): T[] {
  const out: T[] = []
  if (admission.closedThroughMs === null) return out
  for (const input of inputs) if (admission.includedOpIds.has(bytesToHex(input.opId))) out.push(input)
  return out
}
