import { tryDecodePackageNode, tryParseCasRef, type ContentAddressedStore } from '@chronolog/records'
import type { ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'

/** Specifiers whose import means a provided builtin is used (the standard modules built on it included). */
const BUILTIN_SPECIFIERS: Readonly<Record<string, ProvidedBuiltin>> = {
  'chronolog:sqlite': 'chronolog:sqlite',
  'chronolog/sql': 'chronolog:sqlite',
  'chronolog/sqlite-helpers': 'chronolog:sqlite',
  'chronolog/registry': 'chronolog:sqlite',
  'chronolog/source': 'chronolog:sqlite',
}
/** The builtins this scan can find (a machine is granted by derivation descriptors, not imports). */
const SCANNED: readonly ProvidedBuiltin[] = ['chronolog:sqlite']
const builtinOf = (spec: string): ProvidedBuiltin | undefined => Object.hasOwn(BUILTIN_SPECIFIERS, spec) ? BUILTIN_SPECIFIERS[spec] : undefined
/** Static (`from '…'`, bare `import '…'`) and dynamic (`import('…')`) specifiers; text elsewhere (comments, strings) never counts. */
const IMPORT_SPEC_RE = /\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s*['"]([^'"]+)['"]/gu

export interface BuiltinNeed {
  readonly builtins: ReadonlySet<ProvidedBuiltin>
  readonly incomplete: boolean
}

/** Fetch one node (not what it links) into the store a walk reads. */
export type NodeFetcher = (hash: string) => Promise<unknown>

/**
 * Walk module references (`cas:` refs or import-map specifiers resolved by `resolve`) and add the
 * provided builtins they use to `found`: a package's declared `builtins`, a source's import specifiers.
 * With `fetchNode`, a module missing here is fetched alone as the walk reaches it, so only the
 * modules the entry imports are fetched, never the rest of its import map.
 */
async function walkModules(cas: ContentAddressedStore, queue: string[], resolve: (spec: string) => string | undefined, found: Set<ProvidedBuiltin>, fetchNode?: NodeFetcher): Promise<BuiltinNeed> {
  let incomplete = false
  const visited = new Set<string>()
  const done = (): boolean => found.size === SCANNED.length
  while (!done() && queue.length > 0) {
    const item = queue.shift()!
    if (visited.has(item)) continue
    visited.add(item)
    const direct = builtinOf(item)
    if (direct !== undefined) { found.add(direct); continue }
    const ref = tryParseCasRef(item) !== null ? item : resolve(item)
    if (ref === undefined || !ref.startsWith('cas:sha256-')) continue
    let node = await cas.get(ref.slice(11), 'any')
    if (node === null && fetchNode !== undefined) {
      await fetchNode(ref.slice(11)).catch(() => {})
      node = await cas.get(ref.slice(11), 'any')
    }
    if (node === null) { incomplete = true; continue }
    const pkg = tryDecodePackageNode(node.bytes)
    if (pkg !== null) {
      for (const name of SCANNED) if ((pkg.builtins as readonly string[]).includes(name)) found.add(name)
      for (const depRef of Object.values(pkg.dependencies)) if (!visited.has(depRef)) queue.push(depRef)
      continue
    }
    const text = new TextDecoder().decode(node.bytes)
    IMPORT_SPEC_RE.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = IMPORT_SPEC_RE.exec(text)) !== null) {
      const dep = match[1] ?? match[2] ?? match[3]
      if (dep === undefined) continue
      const builtin = builtinOf(dep)
      if (builtin !== undefined) found.add(builtin)
      else if (!visited.has(dep) && resolve(dep) !== undefined) queue.push(dep)
    }
  }
  return { builtins: found, incomplete }
}

/**
 * The provided builtins one page-log binding's program uses: those its module closure imports,
 * among those the binding grants (`granted`, the runtime defaults when it names none).
 */
export async function moduleBuiltins(cas: ContentAddressedStore, module: string, imports: Readonly<Record<string, string>>, granted: Readonly<Record<string, string>>, fetchNode?: NodeFetcher): Promise<BuiltinNeed> {
  const found = new Set<ProvidedBuiltin>()
  try {
    const queue = [module]
    if (tryParseCasRef(module) === null && Object.hasOwn(imports, module)) queue.push(imports[module]!)
    const walked = await walkModules(cas, queue, spec => Object.hasOwn(imports, spec) ? imports[spec] : undefined, found, fetchNode)
    return { builtins: new Set([...walked.builtins].filter(b => Object.hasOwn(granted, b))), incomplete: walked.incomplete }
  } catch {
    return { builtins: new Set(), incomplete: true }
  }
}
