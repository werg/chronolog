import { capable } from './datalog-authority.js'
import type { WholeKey } from './log-keys.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import { OTHER_HOST_TELLS_MS, standingCheckpoint } from './log-service-state.js'
import type { ServiceSubmitting } from './log-service-submitting.js'
import { authorityGenesisOf, domainRecordOf, isOpen } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { contentNamer, LogStoreKeys } from './log-session-storage.js'
import type { LogCheckpoint } from './log-session-types.js'
import { rootNamed } from './signed-root.js'
import { bytesToHex, hexToBytes, KEY_SCHEME, perfCount, takeOldest, templateOf } from '@chronolog/canonical'
import { APPLY_OUTBOX, encodeEntry, markName, markPath, MAX_OUTBOX_DELIVER_BATCH, onceMark, outboxSenderAllowed, parseOutboxReceiverKey, type ShownRows, signDrafts } from '@chronolog/kernel'
import { decodeStateNode } from '@chronolog/materializer/state-node'
import { decodeCasNode } from '@chronolog/records'
import { type PartsTree, type Path, preloadStateTree, stateParts } from '@chronolog/state-tree'
import { selfWordValues } from '@chronolog/state-tree/shown'

/** How many delivered outbox rows a service remembers. */
const OUTBOX_SENT_KEPT = 16_384

/** What `ServiceOutbox` works with. */
export interface ServiceOutboxParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly keys: Pick<ServiceKeys, 'keysOfShown_'>
  readonly logs: Pick<ServiceLogs, 'findLog_' | 'loaded_'>
  readonly submitting: Pick<ServiceSubmitting, 'takeEntries_'>
}

/** What a public domain sends to another one of its log. */
export class ServiceOutbox {
  readonly #parts: ServiceOutboxParts
  readonly #calls: ServiceCallQueue
  /**
   * The rows that this service delivered (`deliverPublicOutbox`), and the program of their receiver then. The published state shows a delivery only with the
   * receiver's next checkpoint, and never one that its program refused: without this each checkpoint of the sender would bring another entry for it.
   */
  readonly #outboxSent = new Map<string, string>()

  constructor(parts: ServiceOutboxParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Deliver pending `public → public` sibling-domain outbox rows directly from published public checkpoints
   * without running any reducer or holding any private keys (`docs/CROSS_DOMAIN.md §2.3`).
   */
  async deliverPublicOutbox(logId: string): Promise<number> {
    await preloadStateTree()
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.findLog_(logId)
      if (log === null) return 0
      const openPublicTree = async (domain: string): Promise<{ readonly cp: LogCheckpoint; readonly root: Uint8Array; readonly parts: ReturnType<typeof stateParts>; readonly tree: PartsTree; readonly readAt: (path: Path, mode?: 'whole' | 'keys') => Promise<unknown>; readonly prove: (paths: readonly Path[]) => Promise<Uint8Array> } | null> => {
        if (!isOpen(log.authority.began, domain)) return null
        const cp = await this.#calls.get_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
        if (cp === null || standingCheckpoint(log, cp) === null) return null
        const stateHash = (await this.#calls.get_<readonly string[]>(LogStoreKeys.contentNames(logId, contentNamer.state(domain))))?.[0] ?? null
        const named = rootNamed(cp.votes)
        if (stateHash === null || named === null) return null
        const root = hexToBytes(named.stateRoot)
        const parts = stateParts(undefined, true)
        const links = new Map<string, readonly { readonly hash: string }[]>()
        const tops = new Map<string, string>([[named.stateRoot, stateHash]])
        const loaded = new Set<string>()
        const fetchDigest = async (digest: Uint8Array): Promise<boolean> => {
          const hex = bytesToHex(digest)
          if (loaded.has(hex)) return true
          const loc = parts.placeOf(digest)
          const hash = loc === null ? tops.get(hex) : links.get(bytesToHex(loc.node))?.[loc.at]?.hash
          if (hash === undefined) return false
          const raw = await this.#calls.callCas_.getRaw(hash, 'public')
          if (raw === null) return false
          const node = decodeCasNode(raw)
          const sp = decodeStateNode(node)
          if (sp === null) return false
          parts.load(digest, sp.bytes)
          links.set(hex, sp.links)
          loaded.add(hex)
          return true
        }
        const tree = parts.open(root)
        const readAt = async (path: Path, mode: 'whole' | 'keys' = 'whole'): Promise<unknown> => {
          for (;;) {
            const ans = parts[mode](tree, path)
            if (ans.found === false) return null
            if (ans.found === 'value') return ans.value
            for (const d of ans.digests) {
              if (!await fetchDigest(d)) return null
            }
          }
        }
        const prove = async (paths: readonly Path[]): Promise<Uint8Array> => {
          for (;;) {
            const ans = parts.proofOf(tree, paths)
            if ('found' in ans) {
              if (!await fetchDigest(ans.digest)) throw new Error('PUBLIC_OUTBOX_NODE_MISSING')
              continue
            }
            return ans
          }
        }
        return { cp, root, parts, tree, readAt, prove }
      }

      let delivered = 0
      const logBytes = hexToBytes(logId)
      const targetTrees = new Map<string, Awaited<ReturnType<typeof openPublicTree>>>()
      const getTargetTree = async (domain: string) => {
        if (!targetTrees.has(domain)) targetTrees.set(domain, await openPublicTree(domain))
        return targetTrees.get(domain)!
      }

      try {
        for (const spec of log.authority.began.records) {
          const sourceDomain = spec.domain
          const src = await openPublicTree(sourceDomain)
          if (src === null) continue
          try {
            const receivers = await src.readAt(['out'], 'keys') as string[] | null
            if (!Array.isArray(receivers) || receivers.length === 0) continue

            for (const receiverKey of receivers) {
              const target = parseOutboxReceiverKey(receiverKey)
              if (target === null || target.logId !== undefined) continue
              const targetSpec = domainRecordOf(log.authority.began, target.domain)
              if (targetSpec === undefined || !isOpen(log.authority.began, target.domain)) continue
              if (!capable(authorityGenesisOf(log.genesis), log.authority, this.#parts.identity.id, 'write', `topic:${target.topic}`, this.#parts.now())) continue

              const ids = await src.readAt(['out', receiverKey], 'keys') as string[] | null
              if (!Array.isArray(ids) || ids.length === 0) continue
              // A topic that somebody introduced has no binding among the rules
              const binding = log.authority.bindingOf(target.topic) ?? log.authority.bindingOf(templateOf(target.topic, target.domain) ?? target.topic)
              const listed = (binding?.config as { readonly takesOutboxFrom?: unknown } | null | undefined)?.takesOutboxFrom, takes = Array.isArray(listed) ? listed as readonly string[] : [], program = binding?.programHash ?? ''
              const sentAs = (id: string): string => JSON.stringify([logId, sourceDomain, receiverKey, id])

              const dst = await getTargetTree(target.domain)
              const pending: Array<{ readonly id: string; readonly source: string; readonly payload: unknown; readonly entry: unknown; readonly ends: number | null }> = []
              for (const id of ids) {
                if (this.#outboxSent.get(sentAs(id)) === program) continue
                const source = await src.readAt(['out', receiverKey, id, 'source'])
                if (binding !== undefined && typeof source === 'string' && !outboxSenderAllowed(takes, 'self', sourceDomain, source)) continue
                const payload = await src.readAt(['out', receiverKey, id, 'payload'])
                const rawEntry = await src.readAt(['out', receiverKey, id, 'entry'], 'whole')
                const ends = await src.readAt(['out', receiverKey, id, 'ends'])
                const entry = rawEntry instanceof Uint8Array ? bytesToHex(rawEntry) : (rawEntry ?? '')
                if (typeof source !== 'string') continue
                const endsMs = typeof ends === 'number' ? ends : null
                // Nobody can take it any more: who may write its topic takes it out
                if (endsMs !== null && endsMs < this.#parts.now()) continue
                if (dst !== null) {
                  const mName = markName({
                    place: `${logId}/${sourceDomain}`,
                    mark: onceMark(['topic', target.topic], { log: logBytes, domain: sourceDomain, map: ['out', receiverKey], key: id }),
                    ends: endsMs,
                  })
                  const existing = await dst.readAt(['once', ...markPath(mName)])
                  if (existing !== null && existing !== undefined) continue
                }
                pending.push({ id, source, payload, entry, ends: endsMs })
              }
              if (pending.length === 0) continue

              const voteKeys = await this.#parts.keys.keysOfShown_(logId, src.cp.votes)
              const word = selfWordValues(src.cp.votes)
              for (let i = 0; i < pending.length; i += MAX_OUTBOX_DELIVER_BATCH) {
                const chunk = pending.slice(i, i + MAX_OUTBOX_DELIVER_BATCH)
                const rows: Array<{ readonly path: Path; readonly taker: Path | null }> = []
                const proofPaths: Path[] = []
                for (const row of chunk) {
                  const basePath: Path = ['out', receiverKey, row.id]
                  rows.push({ path: basePath, taker: ['topic', target.topic] })
                  rows.push({ path: [...basePath, 'source'], taker: null })
                  rows.push({ path: [...basePath, 'head'], taker: null })
                  proofPaths.push(basePath, [...basePath, 'ends'], [...basePath, 'source'], [...basePath, 'head'])
                }
                const proof = await src.prove(proofPaths)
                const shown: ShownRows = { of: ['self', sourceDomain], root: src.root, word, rows, proof }
                const [signed] = signDrafts(this.#parts.identity, [{
                  log: logBytes,
                  domain: target.domain,
                  at: this.#parts.now() + i,
                  commands: [{ topic: target.topic, command: APPLY_OUTBOX, input: { items: chunk.map(r => ({ id: r.id, source: r.source, payload: r.payload, entry: r.entry })) } }],
                  shown: [shown],
                }])
                const keys: WholeKey[] = [[KEY_SCHEME, this.#parts.identity.publicKey]]
                for (const v of src.cp.votes) {
                  const k = voteKeys(v.head.by)
                  if (k !== null) keys.push([KEY_SCHEME, k])
                }
                const [res] = await this.#parts.submitting.takeEntries_(logId, target.domain, [{ entry: encodeEntry(signed!), keys }], [this.#parts.identity.id])
                if (res?.ok !== true) continue
                delivered += chunk.length
                for (const { id } of chunk) {
                  if (this.#outboxSent.size >= OUTBOX_SENT_KEPT) takeOldest(this.#outboxSent)
                  this.#outboxSent.set(sentAs(id), program)
                }
              }
            }
          } finally {
            src.parts.release(src.tree)
            src.parts.close()
          }
        }
      } finally {
        for (const dst of targetTrees.values()) {
          if (dst !== null) {
            dst.parts.release(dst.tree)
            dst.parts.close()
          }
        }
      }
      return delivered
    })
  }

  deliverSoon_(logId: string): void {
    const run = (): void => { void this.deliverPublicOutbox(logId).catch(() => { perfCount('service.outbox.failed') }) }
    const first = this.#parts.logs.loaded_.get(logId)?.authority.hosts?.find(h => h.keeps === 'all')
    if (first === undefined || first.key === this.#parts.identity.id) queueMicrotask(run)
    else { const timer = setTimeout(run, OTHER_HOST_TELLS_MS); (timer as { unref?: () => void }).unref?.() }
  }
}

/** What of it is called on a `LogService`. */
export type ServiceOutboxCalls = Pick<ServiceOutbox, 'deliverPublicOutbox'>
