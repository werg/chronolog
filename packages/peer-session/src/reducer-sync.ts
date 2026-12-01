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
import { isBuiltinOnlyStandardModule, STANDARD_MODULE_SOURCES } from '@chronolog/materializer/std-modules'
import type { GenesisCasNode, PackedBundleInput } from './genesis.js'

/** The live `$reducers` state (or the part of it this plan reads). */
export interface ReducersStateLike {
  readonly imports?: Readonly<Record<string, string>>
  readonly topics?: Readonly<Record<string, TopicBinding>>
}

/** The live `$seals` state (or the reducer seal map this plan consults). */
export interface SealsStateLike {
  readonly reducers?: Readonly<Record<string, boolean>>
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
  /**
   * Include pinned `chronolog/*` standard modules from this Chronolog build:
   * - `true`: diff every `chronolog/*` specifier currently present in `current.imports`.
   * - `string[]`: diff those specific `chronolog/*` standard specifiers.
   * Explicit `imports` entries always take precedence.
   */
  readonly includeStandardModules?: boolean | readonly string[]
  /**
   * Optional `$seals` state (`session.topic('$seals')`): sealed topics and the imports they pin
   * are excluded from `input` and reported in `blockedBySeals` instead of producing an op the
   * kernel will reject.
   */
  readonly seals?: SealsStateLike | null
}

export interface ReducerSyncPlan {
  /** The `$reducers` input to submit (one public operation), or null when the log already matches. */
  readonly input: { readonly imports?: Readonly<Record<string, string>>; readonly topics?: Readonly<Record<string, TopicBinding>> } | null
  /** CAS nodes the new imports need; merge them before submitting (`session.mergeFacts({ casNodes })`). */
  readonly casNodes: readonly GenesisCasNode[]
  readonly changedImports: readonly string[]
  readonly changedTopics: readonly string[]
  /** Sealed topic names (`$seals.reducers`) whose planned binding or import changes were skipped. */
  readonly blockedBySeals: readonly string[]
}

const sameBinding = (a: TopicBinding | undefined, b: TopicBinding): boolean => a !== undefined
  && canonicalJson({ module: a.module, export: a.export ?? null, config: a.config ?? null, group: a.group ?? null, closedImports: a.closedImports === true })
    === canonicalJson({ module: b.module, export: b.export ?? null, config: b.config ?? null, group: b.group ?? null, closedImports: b.closedImports === true })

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
  if (options.includeStandardModules === true) {
    for (const spec of Object.keys(current.imports ?? {})) {
      if (!Object.hasOwn(STANDARD_MODULE_SOURCES, spec)) continue
      const source = STANDARD_MODULE_SOURCES[spec]!
      const bytes = utf8(source)
      const hash = computeCasHash(bytes)
      wanted[spec] = `cas:sha256-${hash}`
      add(hash, bytes, 'public')
    }
  } else if (options.includeStandardModules !== undefined && options.includeStandardModules !== false) {
    for (const spec of options.includeStandardModules) {
      if (!Object.hasOwn(STANDARD_MODULE_SOURCES, spec)) throw new Error(`UNKNOWN_STANDARD_MODULE:${spec}`)
      const source = STANDARD_MODULE_SOURCES[spec]!
      const bytes = utf8(source)
      const hash = computeCasHash(bytes)
      wanted[spec] = `cas:sha256-${hash}`
      add(hash, bytes, 'public')
    }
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

  const sealedTopics = new Set(
    Object.entries(options.seals?.reducers ?? {})
      .filter(([, pinned]) => pinned === true)
      .map(([topic]) => topic),
  )
  const sealedImportSpecs = new Map<string, string[]>()
  const sealedAmbientImports: string[] = []
  for (const topic of sealedTopics) {
    const binding = current.topics?.[topic]
    if (binding === undefined || binding.closedImports === true) continue
    const resolved = (current.imports !== undefined && Object.hasOwn(current.imports, binding.module))
      ? current.imports[binding.module]!
      : binding.module
    if (!isBuiltinOnlyStandardModule(resolved)) {
      sealedAmbientImports.push(topic)
    } else {
      const list = sealedImportSpecs.get(binding.module) ?? []
      list.push(topic)
      sealedImportSpecs.set(binding.module, list)
    }
  }
  const blocked = new Set<string>()
  const blockedImports = new Set<string>()
  const imports: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(wanted)) {
    if (current.imports?.[spec] === ref) continue
    const blockers = sealedImportSpecs.get(spec) ?? []
    if (sealedAmbientImports.length > 0 || blockers.length > 0) {
      for (const topic of [...sealedAmbientImports, ...blockers]) blocked.add(topic)
      blockedImports.add(spec)
      continue
    }
    imports[spec] = ref
  }
  const topics: Record<string, TopicBinding> = {}
  for (const [topic, binding] of Object.entries(options.topics ?? {})) {
    if (sameBinding(current.topics?.[topic], binding)) continue
    if (sealedTopics.has(topic)) {
      blocked.add(topic)
      continue
    }
    // Applying a binding with its planned module update omitted can run the wrong code.
    if (blockedImports.has(binding.module)) continue
    topics[topic] = binding
  }
  const changedImports = Object.keys(imports).sort()
  const changedTopics = Object.keys(topics).sort()
  const blockedBySeals = [...blocked].sort()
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
    blockedBySeals,
  }
}

export function bytesToBase64(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]!)
  return btoa(out)
}

export interface PrivateReducerSyncPlan {
  /** The `chronolog.reducers.<group>` input to submit (one encrypted op), or null when already synced. */
  readonly input: {
    readonly imports?: Readonly<Record<string, string>>
    readonly topics?: Readonly<Record<string, TopicBinding>>
    readonly modules?: Readonly<Record<string, string>>
    readonly casNodes?: readonly { readonly hash: string; readonly bytes: string; readonly links?: readonly string[] }[]
  } | null
  readonly casNodes: readonly GenesisCasNode[]
  readonly changedImports: readonly string[]
  readonly changedTopics: readonly string[]
}

/**
 * Plan the smallest encrypted `chronolog.reducers.<group>` update that brings a private log to a
 * template's or app's reducers without publishing any app code, topic names, or schemas to public
 * `$reducers` or `control_cas`. Inline verified `modules`/`casNodes` travel inside the encrypted
 * envelope so cold replicas syncing only from a blind mailbox can replay with zero peers online.
 */
export async function planPrivateReducerSync(options: PlanReducerSyncOptions): Promise<PrivateReducerSyncPlan> {
  const current = options.current ?? {}
  const wanted: Record<string, string> = {}
  const inlineModules: Record<string, string> = {}
  const extraCasNodes = new Map<string, { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }>()
  const nodes = new Map<string, GenesisCasNode>()
  const add = (hash: string, bytes: Uint8Array, partition: CasPartition, links: readonly string[] = [], rawSource?: string): void => {
    nodes.set(`${partition}:${hash}`, { hash, bytes: bytes.slice(), partition })
    if (rawSource !== undefined && links.length === 0) {
      inlineModules[`cas:sha256-${hash}`] = rawSource
    } else {
      extraCasNodes.set(hash, { hash, bytes: bytes.slice(), links })
    }
  }
  for (const [spec, source] of Object.entries(options.imports ?? {})) {
    const bytes = utf8(source)
    const hash = computeCasHash(bytes)
    wanted[spec] = `cas:sha256-${hash}`
    add(hash, bytes, 'private', [], source)
  }
  if (options.packages !== undefined) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const [spec, pkg] of Object.entries(options.packages)) {
      const placed = await putPackageDag(cas, pkg, 'private')
      wanted[spec] = placed.ref
      for (const node of await cas.collectSubgraph([placed.hash], { allowedPartition: 'private', maxNodes: 4096, maxBytes: 32 * 1024 * 1024 })) {
        add(node.hash, node.bytes, 'private')
      }
    }
  }
  if (options.bundle !== undefined) {
    for (const [spec, ref] of Object.entries(options.bundle.imports)) wanted[spec] = ref
    for (const node of options.bundle.casNodes) {
      add(node.hash, node.bytes, 'private')
    }
  }
  const imports: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(wanted)) if (current.imports?.[spec] !== ref) imports[spec] = ref
  const topics: Record<string, TopicBinding> = {}
  for (const [topic, binding] of Object.entries(options.topics ?? {})) if (!sameBinding(current.topics?.[topic], binding)) topics[topic] = binding
  const changedImports = Object.keys(imports).sort()
  const changedTopics = Object.keys(topics).sort()
  const neededRefs = new Set(changedImports.map(spec => imports[spec]!))
  const modules: Record<string, string> = {}
  for (const ref of neededRefs) {
    if (Object.hasOwn(inlineModules, ref)) modules[ref] = inlineModules[ref]!
  }
  const encodedCasNodes = changedImports.length === 0
    ? []
    : [...extraCasNodes.values()].map(n => ({
        hash: n.hash,
        bytes: bytesToBase64(n.bytes),
        ...(n.links.length > 0 ? { links: [...n.links] } : {}),
      }))
  const neededHashes = new Set(changedImports.map(spec => imports[spec]!.replace(/^cas:sha256-/u, '')))
  const casNodes = neededHashes.size === 0 ? [] : options.packages === undefined && options.bundle === undefined
    ? [...nodes.values()].filter(node => neededHashes.has(node.hash))
    : [...nodes.values()]
  return {
    input: changedImports.length === 0 && changedTopics.length === 0 ? null : {
      ...(changedImports.length === 0 ? {} : { imports }),
      ...(changedTopics.length === 0 ? {} : { topics }),
      ...(Object.keys(modules).length === 0 ? {} : { modules }),
      ...(encodedCasNodes.length === 0 ? {} : { casNodes: encodedCasNodes }),
    },
    casNodes,
    changedImports,
    changedTopics,
  }
}
