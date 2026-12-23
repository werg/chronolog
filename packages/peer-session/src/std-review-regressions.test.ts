import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { createSqliteCasDriver } from 'chronolog-db'

const LOG = 'a'.repeat(64)
const ADMIN = 'b'.repeat(64)
const PUBLISHER = 'c'.repeat(64)

/** Drives one standard program (or a small app module over it) straight through the sandbox. */
async function harness(app: Record<string, string> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports: Record<string, string> = {}
  for (const [name, source] of Object.entries(STANDARD_MODULE_SOURCES)) imports[name] = casRef(await cas.put(utf8(source), [], 'public'))
  for (const [name, source] of Object.entries(app)) imports[name] = casRef(await cas.put(utf8(source), [], 'public'))
  const sandbox = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
  let seq = 0
  const invoke = async (moduleSpecifier: string, exportName: string, method: 'reduce' | 'describe', payload: JsonValue, author = ADMIN, state: JsonValue = null) => {
    const opId = (++seq).toString(16).padStart(64, '0')
    return sandbox.invoke({
      imports,
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      moduleSpecifier,
      exportName,
      method,
      logId: LOG,
      state,
      payload,
      tx: { logId: LOG, opId, author, authorTimestampMs: 1_700_000_000_000 + seq, operationId: opId },
      topics: {},
      authorityGrants: { [ADMIN]: ['reader', 'writer', 'administrator', 'publisher'], [PUBLISHER]: ['reader', 'writer', 'publisher'] },
      executionState: null,
      publicOnly: true,
      cas,
      casPartition: 'public',
      readOnly: method !== 'reduce',
      maxMemoryBytes: 256 * 1024 * 1024,
      maxFuel: 2_000_000,
    })
  }
  return { cas, invoke }
}

describe('standard program review regressions', () => {
  it('treats a publications branch named after an Object.prototype member as new, so its admin check applies', async () => {
    const { invoke } = await harness()
    // `constructor` is the one lowercase branch name that is also an Object.prototype member.
    const configure = { action: 'configureBranch', branch: 'constructor', policy: { label: 'mine' } }
    const byPublisher = await invoke('chronolog/publications', 'signedReleases', 'reduce', configure, PUBLISHER)
    expect(byPublisher).toMatchObject({ ok: true, value: { ok: false, code: 'admin_required' } })
    const byAdmin = await invoke('chronolog/publications', 'signedReleases', 'reduce', { action: 'configureBranch', branch: 'constructor', policy: { label: 'ours' } }, ADMIN)
    expect(byAdmin).toMatchObject({ ok: true, value: { ok: true } })
  })

})
