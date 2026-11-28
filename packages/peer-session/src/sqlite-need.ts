/**
 * Does a log's reducer configuration need `chronolog:sqlite`? Scans `$reducers` bindings, mounted
 * logs' `$reducers`, scoped packages' `builtins` and module sources' import specifiers, so the
 * session loads the SQLite-CAS driver lazily, only for logs that use it.
 */
import { tryDecodePackageNode, tryParseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { assertValidReducersConfig, type JsonValue } from '@chronolog/protocol'

const SQLITE_SPECIFIERS = ['chronolog:sqlite', 'chronolog/sql', 'chronolog/sqlite-helpers', 'chronolog/registry'] as const
const IMPORT_SPEC_RE = /\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/gu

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
): Promise<{ readonly needs: boolean; readonly incomplete: boolean }> {
  let incomplete = false
  try {
    const queue: string[] = []
    const visited = new Set<string>()
    let needs = false
    const checkReducersCfg = (cfgRaw: JsonValue): void => {
      const c = assertValidReducersConfig(cfgRaw)
      for (const [topicName, binding] of Object.entries(c.topics)) {
        if (skipTopic(topicName)) continue
        if ((SQLITE_SPECIFIERS as readonly string[]).includes(binding.module)) { needs = true; return }
        const ref = tryParseCasRef(binding.module) !== null ? binding.module : c.imports[binding.module]
        if (ref !== undefined) queue.push(ref)
        queue.push(binding.module)
      }
    }
    const cfg = assertValidReducersConfig(reducersRaw)
    checkReducersCfg(reducersRaw)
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
      const ref = tryParseCasRef(item) !== null ? item : cfg.imports[item]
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
      if (SQLITE_SPECIFIERS.some(spec => text.includes(spec))) { needs = true; break }
      IMPORT_SPEC_RE.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = IMPORT_SPEC_RE.exec(text)) !== null) {
        const dep = match[1] ?? match[2]
        if (dep !== undefined && !visited.has(dep) && Object.hasOwn(cfg.imports, dep)) queue.push(dep)
      }
    }
    return { needs, incomplete }
  } catch {
    return { needs: false, incomplete: true } // never memoized as a negative answer
  }
}
