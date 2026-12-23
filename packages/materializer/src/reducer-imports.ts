import { decodeUtf8, getOwn } from '@chronolog/canonical'
import { assertValidReducersConfig, type ReducersConfig } from '@chronolog/protocol'
import { parseCasRef, readBlobDag, resolvePackageRelativePath, tryDecodePackageNode, type CasPartition, type ChronologPackageNode, type ContentAddressedStore } from '@chronolog/records'
import { loadQuickJsModule, MissingDependencyError, QUICKJS_STACK_BYTES, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

export interface ReducerModuleImports {
  /** Only top-level aliases reached by the selected bindings and their static imports. */
  readonly imports: Readonly<Record<string, string>>
  /** CAS roots of reached sources/packages; packages retain their own declared dependency graph. */
  readonly roots: ReadonlySet<string>
  readonly builtins: ReadonlySet<string>
}

function splitBare(specifier: string): { readonly pkgName: string; readonly subpath: string } {
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/')
    if (parts.length >= 2) {
      const rest = parts.slice(2).join('/')
      return { pkgName: `${parts[0]!}/${parts[1]!}`, subpath: rest.length === 0 ? '.' : `./${rest}` }
    }
  }
  const slash = specifier.indexOf('/')
  return slash < 0 ? { pkgName: specifier, subpath: '.' } : { pkgName: specifier.slice(0, slash), subpath: `./${specifier.slice(slash + 1)}` }
}

/**
 * Find the selected reducers' exact static import closure without evaluating any module body.
 * QuickJS parses each source in compile-only mode; empty loader stubs reveal static imports,
 * side-effect imports and re-exports without resolving exports or running initialization code.
 * Computed dynamic imports are not a static dependency declaration and cannot widen this closure.
 */
export async function collectReducerModuleImports(
  config: ReducersConfig,
  topics: readonly string[],
  cas: ContentAddressedStore,
  options: Pick<QuickJsSandboxOptions, 'wasmModule'> & { readonly partition?: CasPartition | 'any'; readonly maxModules?: number; readonly maxBytes?: number } = {},
): Promise<ReducerModuleImports> {
  assertValidReducersConfig(config)
  const partition = options.partition ?? 'any'
  const maxModules = options.maxModules ?? 4096, maxBytes = options.maxBytes ?? 32 * 1024 * 1024
  if (!Number.isSafeInteger(maxModules) || maxModules < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new Error('REDUCER_IMPORT_LIMIT_INVALID')
  const qjs = await loadQuickJsModule(options.wasmModule)
  const imports = new Map<string, string>(), roots = new Set<string>(), builtins = new Set<string>()
  const inspected = new Map<string, { readonly pkg: ChronologPackageNode | null; readonly bytes: Uint8Array }>()
  const visited = new Set<string>()
  let bytesRead = 0
  type Module = { readonly hash: string; readonly path?: string; readonly pkg?: ChronologPackageNode }

  const inspect = async (hash: string) => {
    const prior = inspected.get(hash)
    if (prior !== undefined) return prior
    if (inspected.size >= maxModules) throw new Error('REDUCER_IMPORT_MODULE_LIMIT')
    const node = await cas.get(hash, partition)
    if (node === null) throw new MissingDependencyError(hash, 'module')
    const pkg = tryDecodePackageNode(node.bytes, node.links)
    const bytes = pkg === null && node.links.length > 0 ? await readBlobDag(cas, hash, partition, { maxBytes }) : node.bytes
    if (bytes === null) throw new MissingDependencyError(hash, 'module')
    bytesRead += bytes.length
    if (bytesRead > maxBytes) throw new Error('REDUCER_IMPORT_BYTE_LIMIT')
    const value = { pkg, bytes }
    inspected.set(hash, value)
    roots.add(hash)
    return value
  }

  const target = async (ref: string, subpath: string): Promise<Module> => {
    const hash = parseCasRef(ref), entry = await inspect(hash)
    if (entry.pkg === null) {
      if (subpath !== '.') throw new Error(`LEAF_MODULE_NO_SUBPATH:${ref}:${subpath}`)
      return { hash }
    }
    if (entry.pkg.runtime === 'wasm-pure' && subpath === '.') return { hash, pkg: entry.pkg }
    const direct = subpath.startsWith('./') ? subpath.slice(2) : subpath
    const path = getOwn(entry.pkg.exports, subpath) ?? (Object.hasOwn(entry.pkg.files, direct) ? direct : undefined)
    if (path === undefined) throw new Error(`PACKAGE_EXPORT_NOT_FOUND:${ref}:${subpath}`)
    return { hash, pkg: entry.pkg, path }
  }

  const resolve = async (specifier: string, base?: Module): Promise<Module | null> => {
    if (specifier.startsWith('chronolog:')) {
      if (!Object.hasOwn(config.runtime.builtins, specifier)) throw new Error(`BUILTIN_NOT_ENABLED:${specifier}`)
      if (base?.pkg !== undefined && !base.pkg.builtins.some(name => name === specifier)) throw new Error(`BUILTIN_CAPABILITY_DENIED:${specifier}`)
      builtins.add(specifier)
      return null
    }
    if (specifier.startsWith('cas:sha256-')) return target(specifier, '.')
    if (specifier.startsWith('./') || specifier.startsWith('../')) {
      if (base?.pkg === undefined || base.path === undefined) throw new Error(`RELATIVE_IMPORT_OUTSIDE_PACKAGE:${specifier}`)
      const path = resolvePackageRelativePath(base.path, specifier)
      for (const candidate of [path, `${path}.js`, `${path}.mjs`, `${path}/index.js`]) {
        if (Object.hasOwn(base.pkg.files, candidate)) return { hash: base.hash, pkg: base.pkg, path: candidate }
      }
      throw new Error(`PACKAGE_FILE_NOT_FOUND:${base.hash}/${path}`)
    }
    const { pkgName, subpath } = splitBare(specifier)
    if (base?.pkg !== undefined) {
      const exact = getOwn(base.pkg.dependencies, specifier)
      if (exact !== undefined) return target(exact, '.')
      const scoped = getOwn(base.pkg.dependencies, pkgName)
      if (scoped !== undefined) return target(scoped, subpath)
    }
    const alias = Object.hasOwn(config.imports, specifier) ? specifier : pkgName
    const ref = getOwn(config.imports, alias)
    if (ref === undefined) throw new Error(`MODULE_NOT_FOUND:${specifier}`)
    imports.set(alias, ref)
    return target(ref, alias === specifier ? '.' : subpath)
  }

  const visit = async (module: Module): Promise<void> => {
    const id = module.path === undefined ? `cas:${module.hash}` : `pkg:${module.hash}/${module.path}`
    if (visited.has(id)) return
    visited.add(id)
    if (visited.size > maxModules) throw new Error('REDUCER_IMPORT_MODULE_LIMIT')
    // A pure WASM package's declared CAS graph is self-contained, with no JS import-map aliases.
    if (module.pkg?.runtime === 'wasm-pure') return
    const file = await inspect(module.path === undefined ? module.hash : parseCasRef(module.pkg!.files[module.path]!))
    if (file.pkg !== null) throw new Error(`PACKAGE_FILE_NOT_SOURCE:${id}`)
    // Direct WASM modules are likewise hash-pinned resources, not JavaScript source.
    if (file.bytes.length >= 4 && file.bytes[0] === 0 && file.bytes[1] === 97 && file.bytes[2] === 115 && file.bytes[3] === 109) return
    const requested = new Set<string>()
    const runtime = qjs.newRuntime()
    runtime.setMemoryLimit(64 * 1024 * 1024)
    runtime.setMaxStackSize(QUICKJS_STACK_BYTES)
    runtime.setModuleLoader(() => 'export {};', (_base, specifier) => { requested.add(specifier); return specifier })
    const context = runtime.newContext()
    try {
      const compiled = context.evalCode(decodeUtf8(file.bytes), id, { type: 'module', compileOnly: true })
      if (compiled.error !== undefined) {
        const error = context.dump(compiled.error) as unknown
        compiled.error.dispose()
        throw new Error(`REDUCER_IMPORT_COMPILE:${id}:${JSON.stringify(error)}`)
      }
      compiled.value.dispose()
    } finally { context.dispose(); runtime.dispose() }
    for (const specifier of requested) {
      const dependency = await resolve(specifier, module)
      if (dependency !== null) await visit(dependency)
    }
  }

  for (const topic of [...new Set(topics)].sort()) {
    const binding = config.topics[topic]
    if (binding === undefined) throw new Error(`REDUCER_TOPIC_NOT_BOUND:${topic}`)
    const module = await resolve(binding.module)
    if (module !== null) await visit(module)
  }
  return { imports: Object.fromEntries([...imports].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)), roots, builtins }
}
