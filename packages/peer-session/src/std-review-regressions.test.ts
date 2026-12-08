import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { createSqliteCasDriver } from 'chronolog-db'

const LOG = 'a'.repeat(64)
const ADMIN = 'b'.repeat(64)
const PUBLISHER = 'c'.repeat(64)
const HASH = 'd'.repeat(64)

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
  it('defineSqlReducer describes an application query named sql/schema/tables once, as the application defines it', async () => {
    const { invoke } = await harness({
      'app/db': `
        import { defineSqlReducer } from 'chronolog/sqlite-helpers';
        export default defineSqlReducer({
          commands: {},
          queries: { sql: { description: 'app sql', run: () => 1 }, tables: { description: 'app tables', run: () => 2 } },
        });`,
    })
    const res = await invoke('app/db', 'default', 'describe', null)
    expect(res.ok).toBe(true)
    const queries = (res as unknown as { value: { queries: { name: string; description: string }[] } }).value.queries
    const names = queries.map(q => q.name)
    expect(names.filter(n => n === 'sql')).toHaveLength(1)
    expect(names.filter(n => n === 'tables')).toHaveLength(1)
    expect(names.filter(n => n === 'schema')).toHaveLength(1)
    expect(queries.find(q => q.name === 'sql')?.description).toBe('app sql')
    expect(queries.find(q => q.name === 'tables')?.description).toBe('app tables')
  })

  it('treats a publications branch named after an Object.prototype member as new, so its admin check applies', async () => {
    const { invoke } = await harness()
    // `constructor` is the one lowercase branch name that is also an Object.prototype member.
    const configure = { action: 'configureBranch', branch: 'constructor', policy: { label: 'mine' } }
    const byPublisher = await invoke('chronolog/publications', 'signedReleases', 'reduce', configure, PUBLISHER)
    expect(byPublisher).toMatchObject({ ok: true, value: { ok: false, code: 'admin_required' } })
    const byAdmin = await invoke('chronolog/publications', 'signedReleases', 'reduce', { action: 'configureBranch', branch: 'constructor', policy: { label: 'ours' } }, ADMIN)
    expect(byAdmin).toMatchObject({ ok: true, value: { ok: true } })
  })

  it('rejects malformed outbox content cleanly instead of crashing the reducer', async () => {
    const { cas, invoke } = await harness({
      'app/opening': `
        import { verifyMessage } from 'chronolog/outbox';
        export default {
          reduce(state, tx, ctx) {
            const { batch, opening } = tx.payload;
            return verifyMessage({ logId: ctx.logId, query: () => ({ batch }) }, opening);
          },
        };`,
    })
    const node = async (bytes: string) => casRef(await cas.put(utf8(bytes), [], 'public'))
    const opening = { source: LOG, requestKey: HASH, salt: HASH, index: 0, value: 'hi' }
    const badLink = await node(JSON.stringify({ format: 'chronolog-outbox-node/v1', left: 'zz', right: 'zz' }))
    const batches = [
      { count: 1, root: await node('') },
      { count: 1, root: await node('not json') },
      { count: 1, root: await node('{"format":"chronolog-outbox-leaf/v1","index":0,"leaf":{}}') },
      { count: 2, root: badLink },
      { count: 0, root: badLink },
    ]
    for (const batch of batches) {
      const res = await invoke('app/opening', 'default', 'reduce', { batch, opening })
      expect(res).toMatchObject({ ok: true, value: { ok: false, code: 'outbox:content_invalid' } })
    }
  })
})
