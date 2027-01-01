import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { createSqliteCasDriver } from 'chronolog-db'
import { mayAll } from '../../materializer/src/who-may.fixture.js'

const LOG = 'a'.repeat(64)
const ADMIN = 'b'.repeat(64)
const WRITER = 'c'.repeat(64)

/** Drives one standard program (or a small app module over it) straight through the sandbox. */
async function harness(app: Record<string, string> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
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
      topic: '$publications',
      topics: {},
      whoMay: mayAll({ [ADMIN]: ['read', 'write', 'bind'], [WRITER]: ['read', 'write'] }),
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
  it('treats a publications branch named after an Object.prototype member as new, so it takes `bind`', async () => {
    const { invoke } = await harness()
    // `constructor` is the one lowercase branch name that is also an Object.prototype member.
    const configure = { action: 'configureBranch', branch: 'constructor', policy: { label: 'mine' } }
    const byWriter = await invoke('chronolog/publications', 'signedReleases', 'reduce', configure, WRITER)
    expect(byWriter).toMatchObject({ lacks: { word: 'bind', at: 'topic:$publications' } })
    const byAdmin = await invoke('chronolog/publications', 'signedReleases', 'reduce', { action: 'configureBranch', branch: 'constructor', policy: { label: 'ours' } }, ADMIN)
    expect(byAdmin).toMatchObject({ ok: true, value: { ok: true } })
  })

})
