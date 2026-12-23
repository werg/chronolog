import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type ReducersConfig } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { collectReducerModuleImports } from './reducer-imports.js'

describe('selected reducer module closure', () => {
  it('parses imports, side effects and re-exports without running source or copying unrelated aliases', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const source = async (text: string) => casRef(await cas.put(utf8(text), [], 'public'))
    const imports = {
      selected: await source(`import { value } from 'dependency'; import 'side'; export * from 'reexport'; throw new Error('MUST_NOT_EXECUTE'); export default { reduce(){} };`),
      dependency: await source(`import 'leaf'; export const value = 1;`),
      side: await source(`while (true) {} export {};`),
      reexport: await source(`export { value } from 'dependency';`),
      leaf: await source(`export {};`),
      secret: await source(`// Not selected and must not be disclosed\nexport default {};`),
    }
    const config: ReducersConfig = { runtime: DEFAULT_RUNTIME_MANIFEST, imports, topics: { chosen: { module: 'selected' }, private: { module: 'secret' } } }
    const result = await collectReducerModuleImports(config, ['chosen'], cas)
    expect(Object.keys(result.imports)).toEqual(['dependency', 'leaf', 'reexport', 'selected', 'side'])
    expect(result.roots.has(imports.secret.slice(11))).toBe(false)
    expect([...result.builtins]).toEqual([])
  })

  it('resolves package-relative and scoped dependencies before top-level aliases', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const dep = await putPackageDag(cas, { files: { 'index.js': `export const scoped = true;` } })
    const pkg = await putPackageDag(cas, {
      files: { 'entry.js': `import './nested/file'; export { scoped } from 'dependency';`, 'nested/file.js': `import 'fallback';` },
      exports: { './feature': 'entry.js' }, dependencies: { dependency: dep.ref },
    })
    const fallback = casRef(await cas.put(utf8('export {};'), [], 'public'))
    const selected = casRef(await cas.put(utf8(`import '@app/package/feature';`), [], 'public'))
    const unrelated = casRef(await cas.put(utf8('export const unrelated = true;'), [], 'private'))
    const config: ReducersConfig = { runtime: DEFAULT_RUNTIME_MANIFEST, imports: { selected, '@app/package': pkg.ref, fallback, dependency: unrelated }, topics: { chosen: { module: 'selected' } } }
    const result = await collectReducerModuleImports(config, ['chosen'], cas, { partition: 'public' })
    expect(result.imports).toEqual({ '@app/package': pkg.ref, fallback, selected })
    expect(result.roots.has(dep.hash)).toBe(true)
    expect(result.roots.has(unrelated.slice(11))).toBe(false)
  })

  it('fails closed for unresolved, private-only and malformed selected dependencies', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = casRef(await cas.put(utf8(`import 'missing';`), [], 'private'))
    const config: ReducersConfig = { runtime: DEFAULT_RUNTIME_MANIFEST, imports: { selected: ref }, topics: { chosen: { module: 'selected' } } }
    await expect(collectReducerModuleImports(config, ['chosen'], cas, { partition: 'public' })).rejects.toThrow('MISSING')
    await expect(collectReducerModuleImports(config, ['chosen'], cas)).rejects.toThrow('MODULE_NOT_FOUND:missing')
    const malformed = casRef(await cas.put(utf8('export {'), [], 'public'))
    await expect(collectReducerModuleImports({ ...config, imports: { selected: malformed } }, ['chosen'], cas)).rejects.toThrow('REDUCER_IMPORT_COMPILE')
  })

  it('finds only modules, packages and exports the log names, not what every object inherits', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const text = async (source: string) => casRef(await cas.put(utf8(source), [], 'public'))
    const collect = (imports: Record<string, string>) => collectReducerModuleImports({ runtime: DEFAULT_RUNTIME_MANIFEST, imports, topics: { chosen: { module: 'selected' } } }, ['chosen'], cas)
    const selected = await text(`import 'constructor';`), named = await text('export {};')
    await expect(collect({ selected })).rejects.toThrow('MODULE_NOT_FOUND:constructor')
    expect((await collect({ selected, constructor: named })).imports).toEqual({ constructor: named, selected })
    const pkg = await putPackageDag(cas, { files: { 'index.js': `import 'toString';` } })
    await expect(collect({ selected: pkg.ref })).rejects.toThrow('MODULE_NOT_FOUND:toString')
  })
})
