import { utf8 } from '@chronolog/canonical'
import {
  computeCasHash,
  ContentAddressedStore,
  MemoryBytesStore,
  putPackageDag,
  type CasPartition,
  type PutPackageInput,
} from '@chronolog/records'
import { canonicalJson, type TopicBinding } from '@chronolog/protocol'
import type { GenesisCasNode, PackedBundleInput } from './genesis.js'

/** The live `$reducers` state (or the part of it this plan reads). */
export interface ReducersStateLike {
  readonly imports?: Readonly<Record<string, string>>
  readonly topics?: Readonly<Record<string, TopicBinding>>
}

export interface PlanReducerSyncOptions {
  /** The log's current `$reducers` state (`session.topic('$reducers')`). */
  readonly current: ReducersStateLike | null | undefined
  /** ES Module sources (specifier -> UTF-8 source), as passed to `createLogGenesis({ imports })`. */
  readonly imports?: Readonly<Record<string, string>>
  /** `chronolog-pkg/v1` packages, as passed to `createLogGenesis({ packages })` (public partition). */
  readonly packages?: Readonly<Record<string, PutPackageInput>>
  /** A pre-packed bundle from `packReducers()`. */
  readonly bundle?: PackedBundleInput
  /** Application topic bindings the template declares. */
  readonly topics?: Readonly<Record<string, TopicBinding>>
}

export interface ReducerSyncPlan {
  /** The `$reducers` input to submit (one public operation), or null when the log already matches. */
  readonly input: { readonly imports?: Readonly<Record<string, string>>; readonly topics?: Readonly<Record<string, TopicBinding>> } | null
  /** CAS nodes the new imports need; merge them before submitting (`session.mergeFacts({ casNodes })`). */
  readonly casNodes: readonly GenesisCasNode[]
  readonly changedImports: readonly string[]
  readonly changedTopics: readonly string[]
}

const sameBinding = (a: TopicBinding | undefined, b: TopicBinding): boolean => a !== undefined
  && canonicalJson({ module: a.module, export: a.export ?? null, config: a.config ?? null, group: a.group ?? null })
    === canonicalJson({ module: b.module, export: b.export ?? null, config: b.config ?? null, group: b.group ?? null })

/**
 * Plan the smallest `$reducers` upgrade that brings a live log to a template's reducers.
 *
 * A template pins its reducers the way `createLogGenesis` does, so the same sources yield the
 * same `cas:sha256-…` refs on every log made from it. This compares those refs and the topic
 * bindings with the log's current `$reducers` and returns only what differs: changed or new
 * imports (with their CAS nodes) and changed or new topic bindings. It never removes an import
 * or a binding, and it does not sign: dry-run changed modules (`dryRunReducerUpgrade`), merge
 * `casNodes`, then submit `{ topic: '$reducers', input }` as one public operation. A topic's
 * key group is immutable once bound on a private log; a plan that changes one is rejected by
 * the kernel, not here.
 */
export async function planReducerSync(options: PlanReducerSyncOptions): Promise<ReducerSyncPlan> {
  const current = options.current ?? {}
  const wanted: Record<string, string> = {}
  const nodes = new Map<string, GenesisCasNode>()
  const add = (hash: string, bytes: Uint8Array, partition: CasPartition): void => {
    nodes.set(`${partition}:${hash}`, { hash, bytes: bytes.slice(), partition })
  }
  for (const [spec, source] of Object.entries(options.imports ?? {})) {
    const bytes = utf8(source)
    const hash = computeCasHash(bytes)
    wanted[spec] = `cas:sha256-${hash}`
    add(hash, bytes, 'public')
  }
  if (options.packages !== undefined) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const [spec, pkg] of Object.entries(options.packages)) {
      const placed = await putPackageDag(cas, pkg, 'public')
      wanted[spec] = placed.ref
      for (const node of await cas.collectSubgraph([placed.hash], { allowedPartition: 'public', maxNodes: 4096, maxBytes: 32 * 1024 * 1024 })) {
        add(node.hash, node.bytes, node.partition)
      }
    }
  }
  if (options.bundle !== undefined) {
    for (const [spec, ref] of Object.entries(options.bundle.imports)) wanted[spec] = ref
    for (const node of options.bundle.casNodes) add(node.hash, node.bytes, node.partition)
  }
  const imports: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(wanted)) if (current.imports?.[spec] !== ref) imports[spec] = ref
  const topics: Record<string, TopicBinding> = {}
  for (const [topic, binding] of Object.entries(options.topics ?? {})) if (!sameBinding(current.topics?.[topic], binding)) topics[topic] = binding
  const changedImports = Object.keys(imports).sort()
  const changedTopics = Object.keys(topics).sort()
  // Only the nodes reachable from changed imports travel with the upgrade.
  const neededRoots = new Set(changedImports.map(spec => imports[spec]!.replace(/^cas:sha256-/u, '')))
  const casNodes = neededRoots.size === 0 ? [] : options.packages === undefined && options.bundle === undefined
    ? [...nodes.values()].filter(node => neededRoots.has(node.hash))
    : [...nodes.values()]
  return {
    input: changedImports.length === 0 && changedTopics.length === 0 ? null : {
      ...(changedImports.length === 0 ? {} : { imports }),
      ...(changedTopics.length === 0 ? {} : { topics }),
    },
    casNodes,
    changedImports,
    changedTopics,
  }
}
