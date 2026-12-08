/**
 * Does a log's reducer configuration need `chronolog:sqlite`? Scans `$reducers` bindings, mounted
 * logs' `$reducers`, scoped packages' `builtins` and module sources' import specifiers, so the
 * session loads the SQLite-CAS driver lazily, only for logs that use it.
 */
import { tryDecodePackageNode, tryParseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { assertValidReducersConfig, type JsonValue } from '@chronolog/protocol'

const SQLITE_SPECIFIERS = ['chronolog:sqlite', 'chronolog/sql', 'chronolog/sqlite-helpers', 'chronolog/registry', 'chronolog/source'] as const
/** Static (`from '…'`, bare `import '…'`) and dynamic (`import('…')`) specifiers; text elsewhere (comments, strings) never counts. */
const IMPORT_SPEC_RE = /\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s*['"]([^'"]+)['"]/gu

/**
 * `needs`: some reachable module uses SQLite. `incomplete`: a referenced module is not in CAS yet
 * (a negative answer may change once it arrives). Invalid configurations answer
 * `{ needs: false, incomplete: true }`.
 */
export async function reducersNeedSqlite(
  cas: ContentAddressedStore,
  reducersRaw: JsonValue,
  mountsRaw: JsonValue | null,
  skipTopic: (topic: string) => boolean,
  extraReducers: readonly JsonValue[] = [],
): Promise<{ readonly needs: boolean; readonly incomplete: boolean }> {
  let incomplete = false
  try {
    const queue: string[] = []
    const visited = new Set<string>()
    let needs = false
    const allImports: Record<string, string> = {}
    const checkBindings = (imports: Readonly<Record<string, string>>, topics: Readonly<Record<string, { readonly module: string }>>): void => {
      for (const [spec, ref] of Object.entries(imports)) {
        if (!Object.hasOwn(allImports, spec)) allImports[spec] = ref
      }
      for (const [topicName, binding] of Object.entries(topics)) {
        if (skipTopic(topicName)) continue
        if ((SQLITE_SPECIFIERS as readonly string[]).includes(binding.module)) { needs = true; return }
        const ref = tryParseCasRef(binding.module) !== null ? binding.module : (imports[binding.module] ?? allImports[binding.module])
        if (ref !== undefined) queue.push(ref)
        queue.push(binding.module)
      }
    }
    const checkReducersCfg = (cfgRaw: JsonValue): void => {
      const c = assertValidReducersConfig(cfgRaw)
      checkBindings(c.imports, c.topics)
    }
    const cfg = assertValidReducersConfig(reducersRaw)
    checkReducersCfg(reducersRaw)
    for (const privRaw of extraReducers) {
      if (needs || privRaw === null || typeof privRaw !== 'object' || Array.isArray(privRaw)) continue
      const obj = privRaw as Readonly<Record<string, JsonValue>>
      const privImports: Record<string, string> = {}
      if (obj.imports !== null && obj.imports !== undefined && typeof obj.imports === 'object' && !Array.isArray(obj.imports)) {
        for (const [k, v] of Object.entries(obj.imports as Readonly<Record<string, JsonValue>>)) {
          if (typeof v === 'string') privImports[k] = v
        }
      }
      const privTopics: Record<string, { readonly module: string }> = {}
      if (obj.topics !== null && obj.topics !== undefined && typeof obj.topics === 'object' && !Array.isArray(obj.topics)) {
        for (const [k, v] of Object.entries(obj.topics as Readonly<Record<string, JsonValue>>)) {
          if (v !== null && typeof v === 'object' && !Array.isArray(v) && typeof (v as Readonly<Record<string, JsonValue>>).module === 'string') {
            privTopics[k] = { module: (v as Readonly<Record<string, JsonValue>>).module as string }
          }
        }
      }
      checkBindings(privImports, privTopics)
    }
    // Mounted external logs' $reducers too, so ctx.mountQuery() against SQLite mounts works.
    const mounts = mountsRaw !== null && typeof mountsRaw === 'object' && !Array.isArray(mountsRaw)
      ? (mountsRaw as Readonly<Record<string, JsonValue>>).mounts
      : null
    if (!needs && mounts !== null && mounts !== undefined && typeof mounts === 'object' && !Array.isArray(mounts)) {
      for (const mountEntry of Object.values(mounts)) {
        if (mountEntry === null || typeof mountEntry !== 'object' || Array.isArray(mountEntry)) continue
        const mt = (mountEntry as Readonly<Record<string, JsonValue>>).topics
        if (mt === null || typeof mt !== 'object' || Array.isArray(mt)) continue
        const mounted = (mt as Readonly<Record<string, JsonValue>>).$reducers
        if (mounted !== undefined) {
          try { checkReducersCfg(mounted) } catch { /* ignore invalid mount */ }
        }
      }
    }
    while (!needs && queue.length > 0) {
      const item = queue.shift()!
      if (visited.has(item)) continue
      visited.add(item)
      if ((SQLITE_SPECIFIERS as readonly string[]).includes(item)) { needs = true; break }
      const ref = tryParseCasRef(item) !== null ? item : (allImports[item] ?? cfg.imports[item])
      if (ref === undefined || !ref.startsWith('cas:sha256-')) continue
      const node = await cas.get(ref.slice(11), 'any')
      if (node === null) { incomplete = true; continue }
      const pkg = tryDecodePackageNode(node.bytes)
      if (pkg !== null) {
        if (pkg.builtins.includes('chronolog:sqlite')) { needs = true; break }
        for (const depRef of Object.values(pkg.dependencies)) if (!visited.has(depRef)) queue.push(depRef)
        continue
      }
      const text = new TextDecoder().decode(node.bytes)
      IMPORT_SPEC_RE.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = IMPORT_SPEC_RE.exec(text)) !== null) {
        const dep = match[1] ?? match[2] ?? match[3]
        if (dep === undefined) continue
        if ((SQLITE_SPECIFIERS as readonly string[]).includes(dep)) { needs = true; break }
        if (!visited.has(dep) && (Object.hasOwn(allImports, dep) || Object.hasOwn(cfg.imports, dep))) queue.push(dep)
      }
      if (needs) break
    }
    return { needs, incomplete }
  } catch {
    return { needs: false, incomplete: true } // never memoized as a negative answer
  }
}
