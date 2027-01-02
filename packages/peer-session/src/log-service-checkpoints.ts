import { contentRootOf } from './content-bytes.js'
import { capable } from './authority-asked.js'
import type { SignedHostRequest } from './authority-fold.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { isLogHost } from './log-hosts.js'
import type { ServiceAdmission } from './log-service-admission.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceForgetting } from './log-service-forgetting.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { LogReader } from './log-service-options.js'
import type { ServiceOutbox } from './log-service-outbox.js'
import { idOf, maxFutureSkewMs, standingCheckpoint } from './log-service-state.js'
import { NAMED_PARTS } from './log-session-checkpoint-format.js'
import { authorityGenesisOf, isOpen } from './log-session-genesis.js'
import { type ContentMark, contentNamer, ContentState, LogStoreKeys } from './log-session-storage.js'
import type { BootCheckpoint, LogCheckpoint, PublishedCheckpoint } from './log-session-types.js'
import { PICTURE_MAX_BYTES, type PictureSet } from './picture.js'
import { signedPicture } from './published-picture.js'
import { rootNamed, rootsList, signersOf } from './signed-root.js'
import { MAX_SIGNERS, PAGE, topicTarget } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import { readBlobDag } from '@chronolog/records'
import { checkRoot } from '@chronolog/state-tree/signers'

/** What `ServiceCheckpoints` works with. */
export interface ServiceCheckpointsParts {
  readonly now: () => number
  readonly autoVote: boolean
  readonly calls: ServiceCallQueue
  readonly admission: Pick<ServiceAdmission, 'isStranger_'>
  readonly callers: Pick<ServiceCallers, 'checkDomainRead_' | 'checkRequest_'>
  readonly forgetting: Pick<ServiceForgetting, 'dropCheckpoints_' | 'forgetHidden_' | 'pruneBehindCheckpoint_'>
  readonly keys: Pick<ServiceKeys, 'keysOfShown_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
  readonly names: Pick<ServiceContentNames, 'nameContent_'>
  readonly outbox: Pick<ServiceOutbox, 'deliverSoon_'>
}

/** The checkpoints of a log's domains, and the pictures beside them. */
export class ServiceCheckpoints {
  readonly #parts: ServiceCheckpointsParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceCheckpointsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  getLatestCheckpoint(logId: string, domain: string, options?: LogReader): Promise<PublishedCheckpoint | null> {
    return this.#calls.run_(async () => {
      await this.#parts.callers.checkDomainRead_(await this.#parts.logs.getLog_(logId), domain, options?.reader)
      const checkpoint = await this.#calls.get_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
      return checkpoint === null ? null : { ...checkpoint, state: (await this.#calls.get_<readonly string[]>(LogStoreKeys.contentNames(logId, contentNamer.state(domain))))?.[0] ?? null }
    })
  }

  /**
   * Keep a checkpoint of a domain's final state, signed by enough of those who sign for the log: whoever holds their votes brings it whole.
   * The request comes from one of them, or from who may `anchor` the domain: what stands beside the root isn't signed, and somebody else
   * could spoil it. The service can't tell whether the cut is final, and no reader asks it to: they check the signatures, and what is there against the root.
   */
  publishCheckpoint(logId: string, request: SignedHostRequest<PublishedCheckpoint>): Promise<BootCheckpoint> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId, idOf(request.signer)), { domain, throughMs, before, votes, state, bundle, picture } = request.body
      if (this.#parts.admission.isStranger_(log, idOf(request.signer))) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (log.authority.began.get(domain) === undefined) throw new Error(`UNKNOWN_DOMAIN:${String(domain)}`)
      const asked = await this.#parts.callers.checkRequest_(log, request, 'publish_checkpoint', null)
      if (!asked.ok) throw new Error(`CHECKPOINT_UNAUTHORIZED:${asked.reason}`)
      const signers = signersOf(logId, log.authority), purpose = rootsList(signers.lists, domain), list = signers.lists.get(purpose)!, by = idOf(request.signer)
      if (!Object.hasOwn(list.signers, by) && !isLogHost(log.authority.hosts, by) && !capable(authorityGenesisOf(log.genesis), log.authority, asked.signerHex, 'anchor', domain === AUTHORITY_DOMAIN ? PAGE : topicTarget(domain), this.#parts.now())) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots, refs: unknown = bundle.refs, along: readonly unknown[] = [bundle.first ?? [], bundle.programs ?? []]
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024
          || !along.every(names => Array.isArray(names) && names.length <= NAMED_PARTS && names.every(name => typeof name === 'string' && /^[0-9a-f]{64}$/u.test(name)))) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if (((await this.#calls.get_<ContentMark>(LogStoreKeys.content(logId, r)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
      if (picture !== undefined && JSON.stringify(picture).length > 4096) throw new Error('CHECKPOINT_PICTURE_INVALID')
      if (state !== null && (typeof state !== 'string' || !/^[0-9a-f]{64}$/u.test(state))) throw new Error('CHECKPOINT_STATE_INVALID')
      if (!Array.isArray(before) || before.length > 2 * MAX_SIGNERS || !before.every(v => Array.isArray(v) && Number.isSafeInteger(v[0]) && v[0] >= 0 && typeof v[1] === 'string' && /^[0-9a-f]{64}$/u.test(v[1]))) throw new Error('CHECKPOINT_VOTES_INVALID')
      const named = Array.isArray(votes) && votes.length <= MAX_SIGNERS ? rootNamed(votes) : null
      if (named === null || !Number.isSafeInteger(throughMs) || throughMs > named.cut.throughMs || named.cut.throughMs > this.#parts.now() + maxFutureSkewMs(log, domain)) throw new Error('CHECKPOINT_VOTES_INVALID')
      if (state !== null && ((await this.#calls.get_<ContentMark>(LogStoreKeys.content(logId, state)))?.[0] ?? 0) < ContentState.WHOLE) throw new Error('CHECKPOINT_STATE_UNKNOWN: put the state first')
      // Their keys are here: each of these signers has given its vote before the root counted
      const { picture: made } = checkRoot(signers, domain, votes, await this.#parts.keys.keysOfShown_(logId, votes))
      if (picture !== undefined) {
        const root = contentRootOf(picture)
        if (made === null || root !== bytesToHex(made)) throw new Error('CHECKPOINT_PICTURE_INVALID')
        if (((await this.#calls.get_<ContentMark>(LogStoreKeys.content(logId, root)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_PICTURE_UNKNOWN: put the picture as content first')
      }
      const cp: LogCheckpoint = { domain, throughMs, before, votes, ...(bundle ? { bundle } : {}), ...(picture ? { picture } : {}) }
      const key = EntryKeys.checkpoint(logId, domain), prev = await this.#calls.get_<LogCheckpoint>(key)
      // Its state stays too, for who reads the past from there; the programs do by the bindings that name them
      const names = [...bundle?.roots ?? [], ...(cp.picture === undefined ? [] : [contentRootOf(cp.picture)]), ...(state === null ? [] : [state])]
      if (names.length > 0) await this.#parts.names.nameContent_(logId, contentNamer.checkpoint(domain, throughMs), names)
      if (standingCheckpoint(log, prev) === null || throughMs >= prev!.throughMs) {
        this.#calls.put_(key, cp)
        await this.#parts.names.nameContent_(logId, contentNamer.state(domain), state === null ? [] : [state])
        await this.#parts.forgetting.forgetHidden_(log, domain, 0)
        const outdated = EntryKeys.outdatedCheckpoint(logId, domain)
        if ((await this.#calls.get_<number>(outdated)) !== null) {
          this.#calls.del_(outdated)
          await this.#parts.forgetting.dropCheckpoints_(logId, domain, throughMs)
        }
        if (domain !== AUTHORITY_DOMAIN && prev && throughMs > prev.throughMs) await this.#parts.forgetting.pruneBehindCheckpoint_(log, domain, prev)
        if (this.#parts.autoVote && domain !== AUTHORITY_DOMAIN && isOpen(log.authority.began, domain) && state !== null) {
          this.#parts.outbox.deliverSoon_(logId)
        }
      }
      return cp
    })
  }

  /**
   * Operator: the pictures beside the newest checkpoints of a log's public domains, to go into the page itself: it then draws
   * before it has asked for anything (`openPictures({ published })`). Null where there is none.
   */
  async publishedPictures(logId: string): Promise<PictureSet | null> {
    const log = await this.#parts.logs.getLog_(logId)
    const pictures = await Promise.all(log.authority.began.records.filter(({ domain }) => isOpen(log.authority.began, domain)).map(async ({ domain }) => {
      const checkpoint = standingCheckpoint(log, await this.#calls.get_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain)))
      return checkpoint?.picture === undefined ? null : signedPicture(checkRoot(signersOf(logId, log.authority), domain, checkpoint.votes, await this.#parts.keys.keysOfShown_(logId, checkpoint.votes)), logId, domain, checkpoint.picture,
        ref => readBlobDag(this.#calls.callCas_, contentRootOf(ref), 'public', { maxBytes: PICTURE_MAX_BYTES }).catch(() => null))
    }))
    const found = pictures.filter(picture => picture !== null)
    return found.length === 0 ? null : { by: 'page', pictures: found }
  }
}

/** What of it is called on a `LogService`. */
export type ServiceCheckpointsCalls = Pick<ServiceCheckpoints, 'getLatestCheckpoint' | 'publishCheckpoint' | 'publishedPictures'>
