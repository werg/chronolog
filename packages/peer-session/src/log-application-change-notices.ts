import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { DueWork } from './due-work.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogCircles } from './log-application-circles.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { LogPageSettings } from './log-application-page-settings.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import { NOTICE_MAX_ENTRIES, NOTICE_TAG_HEX, lockboxTag, type DomainLogGenesis, type LogPrincipalIdentity, type LogSession } from './log-session.js'

/**
 * A member with links that hears the log's change notice waits this
 * long for its links to bring what the notice names (`LogChangeNotice`, by `noticeTag`), then syncs
 * unless it holds every tag named (`LogSession.holdsTag`; those of a private domain it cannot read
 * aside): a writer outside the mesh, or a fact no link passed on, is fetched at once. When its links carried the change it syncs at most every
 * `CHANGE_SYNC_LINKED_MS` (finality comes with the votes its links pass on).
 */
export const CHANGE_LINK_GRACE_MS = 400

/** One that votes waits less: everybody waits for its votes. */
const CHANGE_VOTER_GRACE_MS = 100

export const CHANGE_SYNC_LINKED_MS = 10 * 60_000

const isRecordLike = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)

const NOTICE_TAG = new RegExp(`^[0-9a-f]{${NOTICE_TAG_HEX}}$`, 'u')

/** Tags the notices of one grace period name at most before the member just syncs. */
const CHANGE_NAMED_MAX = 4 * NOTICE_MAX_ENTRIES

const noticeTagList = (tags: unknown): tags is string[] => Array.isArray(tags) && tags.length <= NOTICE_MAX_ENTRIES && tags.every(t => typeof t === 'string' && NOTICE_TAG.test(t))

/**
 * The tags a change notice names (`LogChangeNotice`), each with its domain when the notice gives one
 * (`sealed`; `null`: a public domain), or `null` when it does not name all it reports.
 */
function noticeTags(notice: unknown): [string | null, string][] | null {
  if (!isRecordLike(notice) || !noticeTagList(notice.entries)) return null
  const out: [string | null, string][] = notice.entries.map(tag => [null, tag])
  if (notice.sealed === undefined) return out
  if (!Array.isArray(notice.sealed)) return null
  let count = 0
  for (const part of notice.sealed as unknown[]) {
    if (!Array.isArray(part) || part.length !== 2 || typeof part[0] !== 'string' || !noticeTagList(part[1])) return null
    count += part[1].length
    for (const tag of part[1]) out.push([part[0], tag])
  }
  return count > NOTICE_MAX_ENTRIES ? null : out
}

/** The domains a change notice is about, or null where it doesn't say. */
const noticeDomains = (notice: unknown): readonly string[] | null =>
  isRecordLike(notice) && Array.isArray(notice.domains) && notice.domains.every(domain => typeof domain === 'string') ? notice.domains : null

/** What `LogChangeNotices` works with. */
export interface LogChangeNoticesParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly life: LogLife
  readonly due: DueWork
  readonly circles: Pick<LogCircles, 'lookAgain_'>
  readonly delivery: Pick<LogKeyDelivery, 'noteStored_'>
  readonly groups: Pick<LogGroupKeys, 'missingKeys_'>
  readonly peers: Pick<LogPeers, 'linkCount_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'dueNow_' | 'every_' | 'signsStates_'>
  readonly settings: Pick<LogPageSettings, 'allReplay_'>
  readonly starts: Pick<LogCheckpointStarts, 'takes_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'kick_' | 'moved_' | 'running_' | 'wrote_'>
}

/** What a change notice of the service leads to: a sync at once, a little later or not at all, by what the links brought already. */
export class LogChangeNotices {
  readonly #parts: LogChangeNoticesParts
  readonly #session: LogSession

  constructor(parts: LogChangeNoticesParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** What the notices heard since then name (`null`: one could not name them all). */
  #changeNamed: [string | null, string][] | null = []

  /** The domains they are about (`null`: one didn't say). */
  #changeAbout: Set<string> | null = new Set()

  /** A notice since the grace began said the service stored votes, and how many this session held then. */
  #changeVotes: number | null = null

  /** When the last (or next planned) change sync of a member with links is due (opening syncs). */
  #changeSyncAt = Date.now()

  /**
   * The log's change notice: sync, unless links already carried the change (`CHANGE_*`).
   */
  heard_(notice: unknown): void {
    if (isRecordLike(notice) && notice.voters === true) {
      if (this.#session.votersCame()) this.#parts.sync.moved_()
      // It may say nothing else
      if (noticeTags(notice)?.length === 0 && notice.votes !== true && notice.lockboxes === undefined) return
    }
    const named = noticeTags(notice), about = noticeDomains(notice)
    if (isRecordLike(notice) && Array.isArray(notice.asked)) for (const one of notice.asked as unknown[]) {
      if (Array.isArray(one) && typeof one[0] === 'string' && Number.isSafeInteger(one[1])) this.#session.heardAsk(one[0], one[1] as number, null)
    }
    if (isRecordLike(notice) && noticeTagList(notice.lockboxes)) {
      this.#parts.delivery.noteStored_(notice.lockboxes)
    }
    if (this.#parts.peers.linkCount_ === 0) { this.#heardUnlinked(notice, named, about); return }
    // Lockboxes are on the service alone: a member that lacks a key fetches them now
    if (this.#bringsKeys(notice)) { this.#session.mayLack(about ?? undefined); this.#parts.sync.moved_(); return }
    // Fast path: if links (or publicBatch) already delivered every named entry and no votes are
    // flagged, skip the 400 ms grace timer completely.
    if (!this.#parts.due.has('change') && named !== null && named.length > 0 && !(isRecordLike(notice) && notice.votes === true) && named.every(([, tag]) => this.#session.holdsTag(tag))) {
      this.#movedLater()
      return
    }
    if (about === null) this.#changeAbout = null
    else for (const domain of about) this.#changeAbout?.add(domain)
    if (named === null || this.#changeNamed === null || this.#changeNamed.length + named.length > CHANGE_NAMED_MAX) this.#changeNamed = null
    else this.#changeNamed.push(...named)
    if (isRecordLike(notice) && notice.votes === true && this.#changeVotes === null) this.#changeVotes = this.#session.votesTaken
    if (this.#parts.due.has('change')) return
    this.#parts.due.in('change', this.#session.signsFinality ? CHANGE_VOTER_GRACE_MS : CHANGE_LINK_GRACE_MS, () => {
      const entries = this.#changeNamed, domains = this.#changeAbout ?? undefined
      this.#changeNamed = []
      this.#changeAbout = new Set()
      const votesBefore = this.#changeVotes
      this.#changeVotes = null
      if (this.#parts.life.closed) return
      // The service stored votes and no link brought one since: links carry only votes a
      // member pulled, so with every linked member waiting none would come (finality would stall)
      const lacks = entries === null ? null : entries.filter(([, tag]) => !this.#session.holdsTag(tag)), votes = votesBefore !== null && this.#session.votesTaken === votesBefore
      if (votes || lacks?.length !== 0) this.#session.mayLack(domains)
      // Anything named that no link brought (or a notice that could not say) is fetched now
      // (a domain this member cannot read is not fetched by a sync either)
      if (votes || (lacks?.some(([domain]) => domain === null || this.#parts.starts.takes_(domain)) ?? true)) { this.#parts.sync.wrote_(); return }
      this.#movedLater()
    })
  }

  /** Whether the service stored a lockbox this device may wait for, for a group's key or its person's secrets (or more than its notice names). */
  #bringsKeys(notice: unknown): boolean {
    if (!isRecordLike(notice) || notice.lockboxes === undefined) return false
    const { lockboxes } = notice
    this.#parts.circles.lookAgain_()
    this.#session.boxesCame()
    return this.#session.seatSecrets.waits || this.#parts.groups.missingKeys_().some(k => !noticeTagList(lockboxes) || lockboxes.includes(lockboxTag(this.#parts.genesis.logId, { ...k, recipientHex: this.#parts.identity.id })))
  }

  /** Whether this device owes the log a checkpoint, which nobody waits for. */
  #owesLater(): boolean {
    return this.#parts.publishing.every_ > 0 && this.#parts.publishing.signsStates_() && !this.#parts.settings.allReplay_() &&
      [AUTHORITY_DOMAIN, ...this.#session.domains.map(d => d.domain)].some(d => this.#parts.publishing.dueNow_(d) !== null)
  }

  /** Sync for what can wait, at most every `CHANGE_SYNC_LINKED_MS`. */
  #movedLater(): void {
    const now = Date.now()
    if (this.#changeSyncAt <= now) this.#changeSyncAt = Math.max(now, this.#changeSyncAt + CHANGE_SYNC_LINKED_MS)
    this.#parts.sync.kick_(this.#changeSyncAt - now)
  }

  /**
   * A change notice to a member no link reaches: it syncs at once,
   * unless the notice names only entries this member holds. Its own writes come back that way: the
   * submit's acknowledgement and the authority pull after it bring them in, so a sync would pull
   * nothing. A notice that names its entries in part (`null`), flags certificates (`votes`), or flags lockboxes
   * while this member lacks a key still syncs at once; one that names an entry this member does
   * not hold once its own submissions under way have ended syncs then.
   */
  #heardUnlinked(notice: unknown, named: readonly (readonly [string | null, string])[] | null, about: readonly string[] | null): void {
    const flagged = isRecordLike(notice) && (notice.votes === true || this.#bringsKeys(notice))
    if (flagged || named === null) { this.#session.mayLack(about ?? undefined); this.#parts.sync.wrote_(); return }
    const lacking = (): boolean => {
      const lacks = named.filter(([, tag]) => !this.#session.holdsTag(tag))
      if (lacks.length > 0) this.#session.mayLack(about ?? undefined)
      return lacks.some(([domain]) => domain === null || this.#parts.starts.takes_(domain))
    }
    void Promise.all([this.#parts.sync.running_, this.#session.ownWritesSettled()]).catch(() => undefined).then(() => {
      if (this.#parts.life.closed) return
      if (lacking()) { this.#parts.sync.wrote_(); return }
      // What a sync would show of its own writes shows now: an authority they advanced (who may
      // signal, whom to link) and the status
      this.#parts.status.emit_()
      // Something else on this device pulled the entries: what only this session's sync does still has to come
      if (this.#owesLater()) this.#movedLater()
    })
  }
}
