/**
 * What a session made without a connection goes to the service in one request (`LogSession.publishTogether`): the changes of the authority and the
 * writes, with the content that they name, and a log that was begun here is opened with all of it. A session loads this once it has several to give.
 */
import { perfCount } from '@chronolog/canonical'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { signerKeys, type KeptEntry } from './entry-log.js'
import type { ContentToSend } from './log-content-probe.js'
import { contentOf } from './log-programs.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { sealForNow, unpublishedDeclaredRoots, type LogSessionAuthoringAccess } from './log-session-authoring.js'
import type { DomainLogGenesis, GivenEntry, JointEntry, PendingOutboxItem, PutContentRequest, StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { errorMessage, LOG_BATCH_BYTES, lockboxChunks, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'

export interface LogSessionTogetherAccess {
  readonly session: Pick<LogSession, 'closed' | 'noteSent'>
  readonly authoring: LogSessionAuthoringAccess
  readonly host: LogServiceApi
  readonly genesis: DomainLogGenesis
  /** The first facts of a log that no host has yet; null: the host has it. */
  readonly begins: readonly GivenEntry[] | null
  readonly requests: JointRequests
  /** What is known of the host: the content it has, and whether it answered last. */
  readonly sentAt: { readonly holds: Set<string>; answers: boolean }
  /** The changes of the authority that wait here, the oldest first. */
  changes(): readonly KeptEntry[]
  /** Whether a change is under way already, or may be late. */
  goesAlone(row: KeptEntry): boolean
  /** The writes of a domain that somebody has to agree to first. */
  heldBack(domain: string): ReadonlySet<string>
  /** Whether a write may be late, or is one that only voters judge. */
  waits(domain: string, item: PendingOutboxItem, now: number): boolean
  inline(cas: ContentToSend, roots: readonly string[]): Promise<{ readonly kind: 'separate' } | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[] }>
  /** Mark writes as going out. Answers which of them another tab has written again. */
  handOut(domain: string, ids: readonly string[]): Promise<ReadonlySet<string>>
  /** Mark changes as going out. Answers what to call where they are refused, or null where one of them was taken back. */
  sending(rows: readonly KeptEntry[]): Promise<(() => void) | null>
  withoutKnown(entry: JointEntry): JointEntry
  ask<T>(call: () => Promise<T>): Promise<T>
  /** A host has the log. */
  begun(): void
  /** The host has this entry, and the keys that went with it. */
  there(given: JointEntry, row: StoredLogEntry): void
  /** The host has these changes, with their lockboxes. */
  given(rows: readonly KeptEntry[]): void
  /** The host has these writes of a domain. */
  take(domain: string, items: readonly PendingOutboxItem[]): Promise<void>
}

/** The requests of a session with all that waited. */
export interface JointRequests {
  /** The last one. The next looks at what is left once this is answered. */
  last: Promise<unknown> | null
  /** How many entries went so. */
  gone: number
  /** How many of them are writes that no caller has been told of. */
  writes: number
  /** Content that goes with the next one (`publishTogether`). */
  readonly along: Set<string>
}

interface Waiting {
  readonly changes: readonly KeptEntry[]
  /** As they are sent: an item that is sealed anew meanwhile has another copy. */
  readonly items: readonly PendingOutboxItem[]
  /** The changes, then the items. */
  readonly entries: readonly JointEntry[]
  readonly content: { readonly request: PutContentRequest; readonly hashes: readonly string[] } | null
}

/** Whether the service said no, rather than not being there, not being heard in time or having too much to do now. */
const isAnswer = (err: unknown): boolean => (err as { status?: unknown } | null)?.status !== 429 && !(err instanceof TypeError) && !/^LOG_SERVICE_(?:UNREACHABLE|TIMEOUT|ERROR)\b/u.test(errorMessage(err))

/** What waits here, as one request takes it. Null: some of it has to go by itself, or it is too much for one. */
async function waitingHere(session: LogSessionTogetherAccess): Promise<Waiting | null> {
  const { authoring, sentAt: { holds } } = session, changes = session.changes(), items = authoring.pendingOutbox.slice(), registers = authoring.authorityView?.latest().registers
  if (registers === undefined || changes.length + items.length > SUBMIT_BATCH_ENTRIES / 2 || changes.some(row => session.goesAlone(row))) return null
  const now = authoring.now(), byDomain = new Map<string, PendingOutboxItem[]>()
  for (const item of items) byDomain.set(item.domain, [...byDomain.get(item.domain) ?? [], item])
  for (const [domain, some] of byDomain) {
    const heldBack = session.heldBack(domain)
    if (registers.began.get(domain) === undefined || some.some(item => heldBack.has(item.factId) || session.waits(domain, item, now))) return null
  }
  if (items.length > 0) await sealForNow(authoring, items)
  if (items.some(item => item.row.entry === undefined)) return null
  const sent = items.map(item => ({ ...item })), given = (entry: Uint8Array): GivenEntry => ({ entry, keys: signerKeys([entry], authoring.keyOf) })
  const entries: JointEntry[] = [
    ...changes.map(row => ({ domain: AUTHORITY_DOMAIN, ...given(row.entry!), ...(row.mine?.boxes === undefined ? {} : { lockboxes: row.mine.boxes }) })),
    ...sent.map(({ domain, row }) => ({ domain, ...given(row.entry!) })),
  ]
  if (entries.reduce((sum, { entry }) => sum + entry.length, 0) > LOG_BATCH_BYTES / 2 || lockboxChunks(changes.flatMap(row => row.mine?.boxes ?? []), LOG_BATCH_BYTES / 2).length > 1) return null
  const cas = authoring.modulePrograms?.options.cas, roots = new Set([...session.requests.along, ...changes.flatMap(row => contentOf(row))].filter(hash => !holds.has(hash)))
  for (const [domain, some] of byDomain) for (const root of await unpublishedDeclaredRoots(authoring, domain, some.map(item => item.entry))) roots.add(root)
  let content: Waiting['content'] = null
  if (roots.size > 0) {
    if (cas === undefined) return null
    try {
      const inline = await session.inline(cas, [...roots])
      if (inline.kind === 'inline') content = inline
      else if (session.begins !== null) return null
      else await authoring.publishContent([...roots])
    } catch (err) {
      // What is refused for good stops only the entry that names it, once each goes by itself
      if (!isAnswer(err)) throw err
      return null
    }
  }
  // Written again by a sibling tab meanwhile
  for (const [domain, some] of byDomain) if ((await session.handOut(domain, some.map(item => item.factId))).size > 0) return null
  // Others were made or taken back meanwhile, or one of the writes was taken back
  const left = session.changes(), queued = new Set(authoring.pendingOutbox)
  return left.length === changes.length && left.every(({ id }, i) => id === changes[i]!.id) && items.every(item => queued.has(item)) ? { changes, items: sent, entries, content } : null
}

/** Give the host what waits here. It takes all of it or nothing. */
export async function giveTogether(session: LogSessionTogetherAccess): Promise<void> {
  const { host, begins, genesis, authoring } = session
  if (begins === null && typeof host.submitTogether !== 'function') return
  const waiting = await waitingHere(session), sentMs = authoring.now()
  if (waiting === null || waiting.entries.length === 0 || session.session.closed) return
  const content = waiting.content === null ? {} : { content: waiting.content.request }
  const unsend = await session.sending(waiting.changes)
  if (unsend === null) return
  const refused = (): void => { unsend(); perfCount('session.together.refused') }
  let accepted = false
  try {
    const taken = await session.ask<{ readonly ok?: boolean }>(async () => begins === null
      ? host.submitTogether(authoring.logId, { entries: waiting.entries.map(entry => session.withoutKnown(entry)), ...content })
      : { ok: true, log: await host.openLog({ genesis, entries: [...begins.map(given => ({ domain: AUTHORITY_DOMAIN, ...given })), ...waiting.entries], ...content }) })
    if (taken.ok !== true) return refused()
    accepted = true
    await took(session, waiting, sentMs)
  } catch (err) { if (accepted || session.session.closed || !isAnswer(err)) throw err; refused() }
}

/** The host has all of it. */
async function took(session: LogSessionTogetherAccess, { changes, items, entries, content }: Waiting, sentMs: number): Promise<void> {
  const { pendingOutbox, store } = session.authoring
  for (const hash of content?.hashes ?? []) session.sentAt.holds.add(hash)
  session.begun()
  const rows = [...changes, ...items.map(({ row }) => row)]
  for (const [i, row] of rows.entries()) session.there(entries[i]!, row)
  session.session.noteSent(rows.map(({ copy }) => copy), sentMs)
  session.given(changes)
  for (const domain of new Set(items.map(item => item.domain))) await session.take(domain, items.filter(item => item.domain === domain))
  const gone = new Set(items.map(item => item.factId))
  let keep = 0
  for (const item of pendingOutbox) if (!gone.has(item.factId)) pendingOutbox[keep++] = item
  pendingOutbox.length = keep
  for (const item of items) store?.deleteOutbox(item.factId)
  await store?.flush()
  session.sentAt.answers = true
  session.requests.gone += changes.length + items.length
  session.requests.writes += items.length
}
