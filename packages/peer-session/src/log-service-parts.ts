import type { ContentHost } from './content-host.js'
import { ServiceAdmission } from './log-service-admission.js'
import { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import { ServiceAuthority } from './log-service-authority.js'
import { ServiceBoot } from './log-service-boot.js'
import { ServiceCallers } from './log-service-callers.js'
import type { CallEnds, ServiceCallQueue } from './log-service-calls.js'
import { ServiceCertificates } from './log-service-certificates.js'
import { ServiceCheckpoints } from './log-service-checkpoints.js'
import { ServiceContentNames } from './log-service-content-names.js'
import { ServiceContentReads } from './log-service-content-reads.js'
import { ServiceContentUploads } from './log-service-content-uploads.js'
import { ServiceCopies } from './log-service-copies.js'
import { ServiceEntries } from './log-service-entries.js'
import { ServiceForgetting } from './log-service-forgetting.js'
import { ServiceHosts } from './log-service-hosts.js'
import { ServiceKeys } from './log-service-keys.js'
import { ServiceLockboxes } from './log-service-lockboxes.js'
import { ServiceLogs } from './log-service-logs.js'
import { ServiceNews } from './log-service-news.js'
import { ServiceNotices } from './log-service-notices.js'
import { ServiceOffers } from './log-service-offers.js'
import type { LogAuthorityCache, LogServiceOptions, ServiceStore } from './log-service-options.js'
import { ServiceOutbox } from './log-service-outbox.js'
import { ServicePulls } from './log-service-pulls.js'
import { ServiceSignalListeners } from './log-service-signal-listeners.js'
import { ServiceSignalRelay } from './log-service-signal-relay.js'
import { ServiceSubmitting } from './log-service-submitting.js'
import { ServiceVoter } from './log-service-voter.js'
import { ServiceVoting } from './log-service-voting.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { BytesStore } from '@chronolog/records'

/** What a service has before its parts. */
export interface ServiceBase {
  readonly calls: ServiceCallQueue
  readonly identity: LogPrincipalIdentity
  readonly store: ServiceStore
  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly now: () => number
  /** `LogServiceOptions.content`: all of it for a request that names a log, and what is given to anybody. */
  readonly shared: ContentHost | null
  readonly sharedWithAll: ContentHost | null
  readonly authorityCache: LogAuthorityCache | null
  readonly isOrigin: (origin: string) => boolean
  readonly suspendedAccount: LogServiceOptions['suspendedAccount'] | null
  readonly prefetch: LogServiceOptions['prefetch'] | null
  readonly autoVote: boolean
  /** What this service signed (`LogServiceOptions.voteStore`); beside the logs it is written in the call's own step. */
  readonly voteStore: BytesStore
}

/** The parts of a log service. Each names in its own interface (`…Parts`) what of the others it uses. */
export interface ServiceParts extends ServiceBase {
  readonly logs: ServiceLogs
  readonly hosts: ServiceHosts
  readonly news: ServiceNews
  readonly lockboxes: ServiceLockboxes
  readonly callers: ServiceCallers
  readonly keys: ServiceKeys
  readonly entries: ServiceEntries
  readonly forgetting: ServiceForgetting
  readonly authority: ServiceAuthority
  readonly changes: ServiceAuthorityChanges
  readonly submitting: ServiceSubmitting
  readonly admission: ServiceAdmission
  readonly offers: ServiceOffers
  readonly boot: ServiceBoot
  readonly pulls: ServicePulls
  readonly certificates: ServiceCertificates
  readonly voter: ServiceVoter
  readonly voting: ServiceVoting
  readonly copies: ServiceCopies
  readonly names: ServiceContentNames
  readonly uploads: ServiceContentUploads
  readonly content: ServiceContentReads
  readonly checkpoints: ServiceCheckpoints
  readonly outbox: ServiceOutbox
  readonly notices: ServiceNotices
  readonly relay: ServiceSignalRelay
  readonly listeners: ServiceSignalListeners
}

/** Make the parts. Each gets this one object: none may use another before all are there, so not in its constructor. */
export function serviceParts(base: ServiceBase): ServiceParts {
  const parts = base as { -readonly [K in keyof ServiceParts]: ServiceParts[K] }
  parts.logs = new ServiceLogs(parts)
  parts.hosts = new ServiceHosts(parts)
  parts.news = new ServiceNews(parts)
  parts.lockboxes = new ServiceLockboxes(parts)
  parts.callers = new ServiceCallers(parts)
  parts.keys = new ServiceKeys(parts)
  parts.entries = new ServiceEntries(parts)
  parts.forgetting = new ServiceForgetting(parts)
  parts.authority = new ServiceAuthority(parts)
  parts.changes = new ServiceAuthorityChanges(parts)
  parts.submitting = new ServiceSubmitting(parts)
  parts.admission = new ServiceAdmission(parts)
  parts.offers = new ServiceOffers(parts)
  parts.boot = new ServiceBoot(parts)
  parts.pulls = new ServicePulls(parts)
  parts.certificates = new ServiceCertificates(parts)
  parts.voter = new ServiceVoter(parts)
  parts.voting = new ServiceVoting(parts)
  parts.copies = new ServiceCopies(parts)
  parts.names = new ServiceContentNames(parts)
  parts.uploads = new ServiceContentUploads(parts)
  parts.content = new ServiceContentReads(parts)
  parts.checkpoints = new ServiceCheckpoints(parts)
  parts.outbox = new ServiceOutbox(parts)
  parts.notices = new ServiceNotices(parts)
  parts.relay = new ServiceSignalRelay(parts)
  parts.listeners = new ServiceSignalListeners(parts)
  base.calls.ends_ = callEnds(parts)
  return parts
}

/** What the parts do as a call ends. */
function callEnds({ logs, hosts, keys, changes, notices, voting }: ServiceParts): CallEnds {
  return {
    stored() {
      hosts.tellHosts_()
      changes.tellAuthorityChanges_()
      notices.tellStored_()
    },
    failed() {
      for (const logId of logs.touched_) voting.forgetCame_(logId)
      logs.forgetTouched_()
      keys.forgetKeysPut_()
      notices.forgetNotices_()
    },
    over() {
      changes.forgetChanges_()
      hosts.forgetHostsChanged_()
      logs.forgetTouches_()
      keys.keysStored_()
    },
  }
}
