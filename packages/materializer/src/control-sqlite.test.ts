import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { controlMayUseSqlite } from './kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'
import { STANDARD_MODULE_IMPORTS, seedStandardModules } from './std-modules.js'

const RUNTIME = { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } }

async function reducers(edit: (imports: Record<string, string>, topics: Record<string, JsonValue>) => void = () => undefined): Promise<JsonValue> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports: Record<string, string> = { ...await seedStandardModules(cas) }
  const custom = `cas:sha256-${await cas.put(utf8('export default { reduce(s) { return { ok: true, state: s } } }'), [], 'public')}`
  imports['@app/custom'] = custom
  const topics: Record<string, JsonValue> = {
    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
    $keys: { module: 'chronolog/groups', export: 'keyGroups' },
    $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
    $reducers: { module: 'chronolog/admission', export: 'adminOnlyReducers' },
    notes: { module: 'chronolog/registry' },
  }
  edit(imports, topics)
  return { runtime: RUNTIME, imports, topics }
}

describe('controlMayUseSqlite (shared public evaluations across SQLite and control-only kernels)', () => {
  it('is false when every control binding is a SQLite-free standard module graph', async () => {
    // An application topic bound to a SQLite module does not matter: only `$*` bindings run public ops.
    expect(controlMayUseSqlite(await reducers())).toBe(false)
  })

  it('is true for a control binding to a non-standard module', async () => {
    expect(controlMayUseSqlite(await reducers((_, topics) => { topics.$mounts = { module: '@app/custom' } }))).toBe(true)
  })

  it('is true for a control binding to a standard module that imports chronolog:sqlite', async () => {
    expect(STANDARD_MODULE_IMPORTS['chronolog/registry']).toBeDefined()
    expect(controlMayUseSqlite(await reducers((_, topics) => { topics.$mounts = { module: 'chronolog/registry' } }))).toBe(true)
  })

  it('is true when the import map redirects a standard dependency to another module', async () => {
    expect(controlMayUseSqlite(await reducers(imports => { imports['chronolog/groups'] = imports['@app/custom']! }))).toBe(true)
  })

  it('is true for a state it cannot read', () => {
    expect(controlMayUseSqlite(undefined)).toBe(true)
    expect(controlMayUseSqlite({ topics: 7 })).toBe(true)
  })
})
