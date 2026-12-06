import { bytesToHex } from '@chronolog/canonical'
import type { JsonValue, LogGenesis } from '@chronolog/protocol'
import { createCasReadView, readCasClosure, CasViewCapacityError, type ContentAddressedStore } from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import type { DerivedInterpretation, InterpretationEnvironment } from './interpretation-program.js'
import { contentResourceHashes } from './resource-refs.js'
import { replayHistoryResourceHashes } from './history.js'
import { MissingDependencyError, UnsupportedInterpretationScopeError } from './sandbox-errors.js'
import { SCOPED_INTERPRETATION_CONTEXT } from './interpretation-context.js'

/** A fresh closed CAS view prevents ambient private nodes from becoming hidden dependencies. */
async function scopedCas(source: ContentAddressedStore, publicNodes: readonly Awaited<ReturnType<typeof readCasClosure>>['nodes'][number][], privateRoots: readonly string[]): Promise<ContentAddressedStore> {
  try {
    // Public references never become private grants merely because a private domain is running.
    const privateView = privateRoots.length === 0 ? [] : (await readCasClosure(source, privateRoots, { partition: 'any' })).nodes
    const nodes = privateView.length === 0
      ? publicNodes
      : [...new Map([...publicNodes, ...privateView].map(node => [node.partition + ':' + node.hash, node])).values()]
    // Unused references may be absent. An actual sandbox read still reports missing, never absent.
    return await createCasReadView({ scope: source.scope, nodes })
  } catch (error) {
    if (error instanceof CasViewCapacityError) throw new UnsupportedInterpretationScopeError('private-input-resource-limit', { cause: error })
    throw error
  }
}

/**
 * Each private program sees public facts plus exactly one signed group. Its selected public
 * subsequence must equal the independently derived public plan. Merge the remaining sequences
 * around those common anchors; another group's discovery order cannot change a group's prefix.
 */
export async function deriveScopedInterpretation(options: {
  readonly publicOnly?: boolean
  readonly genesis: LogGenesis
  readonly cas: ContentAddressedStore
  readonly facts: readonly KernelOperationInput[]
  readonly environment: InterpretationEnvironment
  readonly derive: (facts: readonly KernelOperationInput[], environment: InterpretationEnvironment, cas: ContentAddressedStore, partition: string) => Promise<DerivedInterpretation>
}): Promise<DerivedInterpretation> {
  const partitions = options.environment.partitions
  if (partitions !== undefined) {
    if (partitions === null || typeof partitions !== 'object' || Array.isArray(partitions) || Object.keys(partitions).length > 4096) throw new Error('INTERPRETATION_PARTITIONS_INVALID')
    for (const [group, domain] of Object.entries(partitions)) {
      if (!(group === 'default' || /^[0-9a-f]{64}$/u.test(group)) || domain === null || typeof domain !== 'object' || Array.isArray(domain) ||
          Object.keys(domain).some(key => key !== 'views' && key !== 'proposalContext') ||
          domain.views !== undefined && (domain.views === null || typeof domain.views !== 'object' || Array.isArray(domain.views))) throw new Error('INTERPRETATION_PARTITIONS_INVALID')
    }
  }
  const publicFacts: KernelOperationInput[] = []
  const groups = new Map<string, KernelOperationInput[]>()
  for (const fact of options.facts) {
    try { await fact.load?.() } catch { throw new MissingDependencyError(bytesToHex(fact.opId), 'op') }
    if (fact.core.visibility === 'public') publicFacts.push(fact)
    else {
      const group = fact.core.encryptionContext?.group
      if (group === undefined) throw new Error('INTERPRETATION_SCOPE_GROUP_REQUIRED')
      const own = groups.get(group) ?? []
      own.push(fact); groups.set(group, own)
    }
  }
  if (options.publicOnly !== true) {
    const keys = options.genesis.initialTopics.$keys as { readonly groups?: JsonValue } | null | undefined
    const declared = keys?.groups
    const declaredGroups = declared !== null && typeof declared === 'object' && !Array.isArray(declared) ? Object.keys(declared) : []
    // An empty declared domain still has a pinned context, before its first authored command.
    for (const group of [...declaredGroups, ...Object.keys(partitions ?? {})]) {
      if ((group === 'default' || /^[0-9a-f]{64}$/u.test(group)) && !groups.has(group)) groups.set(group, [])
    }
  }
  const publicRoots = [...contentResourceHashes([options.genesis.interpretation, options.genesis.initialTopics.$reducers,
    { views: options.environment.views ?? {}, proposalContext: options.environment.proposalContext ?? null }]),
    ...replayHistoryResourceHashes(publicFacts.map(fact => fact.core))]
  let publicNodes: readonly Awaited<ReturnType<typeof readCasClosure>>['nodes'][number][]
  try { publicNodes = (await readCasClosure(options.cas, publicRoots, { partition: 'public' })).nodes }
  catch (error) {
    if (error instanceof CasViewCapacityError) throw new UnsupportedInterpretationScopeError('private-input-resource-limit', { cause: error })
    throw error
  }
  const run = async (partition: string, facts: readonly KernelOperationInput[]) => {
    const own = partition === 'public' ? undefined : options.environment.partitions?.[partition]
    const environment: InterpretationEnvironment = { views: { ...options.environment.views, ...own?.views },
      proposalContext: own?.proposalContext ?? options.environment.proposalContext ?? null }
    const privateRoots = partition === 'public' ? [] : [...contentResourceHashes([own ?? {}]),
      ...replayHistoryResourceHashes((groups.get(partition) ?? []).map(fact => fact.core))]
    const cas = await scopedCas(options.cas, publicNodes, privateRoots)
    return options.derive(facts, environment, cas, partition)
  }
  const control = await run('public', publicFacts)
  const publicIds = new Set(publicFacts.map(fact => bytesToHex(fact.opId)))
  const positions = new Map(control.commands.map((id, index) => [id, index]))
  const slots: string[][] = Array.from({ length: control.commands.length + 1 }, () => [])
  const domains: Record<string, JsonValue> = { public: control.context }
  const requirements = new Set(control.requirements)
  for (const group of [...groups.keys()].sort()) {
    const result = await run(group, [...publicFacts, ...groups.get(group)!])
    const selectedPublic = result.commands.filter(id => publicIds.has(id))
    if (selectedPublic.length !== control.commands.length || selectedPublic.some((id, index) => id !== control.commands[index])) {
      throw new Error('INTERPRETATION_PUBLIC_SEQUENCE_DIVERGENCE')
    }
    let slot = 0
    for (const id of result.commands) {
      const position = positions.get(id)
      if (position === undefined) slots[slot]!.push(id)
      else slot = position + 1
    }
    domains[group] = result.context
    for (const requirement of result.requirements) requirements.add(requirement)
  }
  const commands: string[] = []
  for (let index = 0; index < slots.length; index++) {
    commands.push(...slots[index]!)
    if (index < control.commands.length) commands.push(control.commands[index]!)
  }
  return { commands, context: { format: SCOPED_INTERPRETATION_CONTEXT, domains } as unknown as JsonValue, requirements: [...requirements].sort() }
}
