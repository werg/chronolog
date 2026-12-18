import { SessionError } from './operation-error.js'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldState } from '@chronolog/kernel'
import { deleteBytesMany, readBytesMany, type BytesStore } from '@chronolog/records'
import { commandOfUpdate, type LogBranchEntry, type PersistedBranchSummary } from './log-branch.js'

const BRANCH_ID = /^[A-Za-z0-9._-]{1,64}$/u
const branchPrefix = (logId: string): string => `lp/${logId}/branch/`

function summary(raw: Uint8Array, id: string): PersistedBranchSummary {
  const meta = decodeKernelCbor(raw) as PersistedBranchSummary
  if (meta?.id !== id || !BRANCH_ID.test(id) || typeof meta.domain !== 'string' ||
      !Number.isSafeInteger(meta.updatedAtMs) || !Number.isSafeInteger(meta.entryCount) ||
      meta.entryCount < 0) throw new SessionError('BRANCH_PERSIST_INVALID')
  return { id, domain: meta.domain, entryCount: meta.entryCount, updatedAtMs: meta.updatedAtMs }
}

/** The fold and its pending commands are one snapshot. The exact metadata
 * bytes read on open fence both replacement and deletion across handles. */
export class BranchJournal {
  readonly casPrefix: string
  readonly #meta: string
  readonly #keys: readonly string[]
  #version: Uint8Array | null = null
  #updatedAt = 0

  constructor(private readonly store: BytesStore, logId: string, readonly domain: string, readonly id: string) {
    if (!BRANCH_ID.test(id)) throw new SessionError('BRANCH_PERSIST_INVALID_ID')
    const prefix = branchPrefix(logId) + id + '/'
    this.casPrefix = `lp/${logId}/cas/${id}/`
    this.#meta = prefix + 'meta'
    this.#keys = [this.#meta, prefix + 'entries', prefix + 'state']
  }

  async load(): Promise<{ entries: readonly LogBranchEntry[]; state: () => DomainFoldState } | null> {
    const [raw, entries, state] = await readBytesMany(this.store, this.#keys)
    if (raw === null && entries === null && state === null) return null
    if (!raw || !entries || !state) throw new SessionError('BRANCH_PERSIST_INCOMPLETE')
    const meta = summary(raw, this.id)
    if (meta.domain !== this.domain) throw new SessionError('BRANCH_PERSIST_DOMAIN_MISMATCH', `BRANCH_PERSIST_DOMAIN_MISMATCH:${meta.domain},${this.domain}`)
    const loaded: unknown = decodeKernelCbor(entries)
    if (!Array.isArray(loaded) || loaded.length !== meta.entryCount ||
        loaded.some((raw: unknown) => {
          const entry = raw as { factId?: unknown; submission?: { updates?: unknown }; outcomes?: unknown } | null
          return typeof entry?.factId !== 'string' || !Array.isArray(entry.submission?.updates) ||
            !entry.submission.updates.length || !Array.isArray(entry.outcomes)
        })) throw new SessionError('BRANCH_PERSIST_INVALID')
    // Older branches used "write" when the command was omitted. Preserve
    // the intent that actually folded, including on publication after reopen.
    for (const entry of loaded as LogBranchEntry[]) {
      const updates = entry.submission.updates
      for (const [index, update] of updates.entries()) {
        const command = entry.outcomes[index]?.command
        if (command === 'write' && update.command === undefined && commandOfUpdate(update) === 'update') {
          Object.assign(update, { command })
        }
      }
    }
    this.#version = raw
    this.#updatedAt = meta.updatedAtMs
    return { entries: loaded, state: () => decodeKernelCbor(state) as DomainFoldState }
  }

  async save(entries: readonly LogBranchEntry[], state: DomainFoldState): Promise<void> {
    const meta: PersistedBranchSummary = {
      id: this.id, domain: this.domain, entryCount: entries.length,
      updatedAtMs: Math.max(Date.now(), this.#updatedAt + 1),
    }
    const version = encodeKernelCbor(meta)
    await this.#replace([version, encodeKernelCbor(entries), encodeKernelCbor(state)])
    this.#version = version
    this.#updatedAt = meta.updatedAtMs
  }

  remove(): Promise<void> { return this.#replace(null) }

  async #replace(values: readonly Uint8Array[] | null): Promise<void> {
    if (this.store.conditionalBatch) {
      const changed = await this.store.conditionalBatch({ key: this.#meta, expected: this.#version },
        this.#keys.map((key, index) => ({ key, value: values?.[index] ?? null })))
      if (!changed) throw new SessionError('BRANCH_PERSIST_CONFLICT')
    } else if (values === null) {
      if (!this.store.delete && !this.store.deleteMany) throw new SessionError('BRANCH_DELETE_UNSUPPORTED')
      await deleteBytesMany(this.store, this.#keys)
    } else if (this.store.putMany) {
      await this.store.putMany(this.#keys.map((key, index) => ({ key, value: values[index]! })))
    } else throw new SessionError('BRANCH_ATOMIC_STORE_REQUIRED')
  }

  static async list(store: BytesStore, logId: string): Promise<readonly PersistedBranchSummary[]> {
    const prefix = branchPrefix(logId)
    let keys: readonly string[]
    if (store.keys) keys = await store.keys(prefix)
    else if (store.iteratePrefix || store.iterateEntries) {
      const found: string[] = []
      const source = store.iteratePrefix?.(prefix) ?? store.iterateEntries!()
      for await (const { key } of source) if (key.startsWith(prefix) && key.endsWith('/meta')) found.push(key)
      keys = found
    } else if (store.entries) keys = (await store.entries()).map(e => e.key).filter(k => k.startsWith(prefix))
    else throw new SessionError('BRANCH_LIST_UNSUPPORTED')
    const out: PersistedBranchSummary[] = []
    const metadata = keys.filter(key => key.endsWith('/meta'))
    for (let i = 0; i < metadata.length; i += 64) {
      const batch = metadata.slice(i, i + 64)
      const rows = await readBytesMany(store, batch)
      for (const [j, raw] of rows.entries()) {
        if (raw === null) continue
        out.push(summary(raw, batch[j]!.slice(prefix.length, -'/meta'.length)))
      }
    }
    return out.sort((a, b) => b.updatedAtMs - a.updatedAtMs || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  }
}
