import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DueWork } from './due-work.js'
import { LogAuthorityWriter } from './log-application-authority.js'
import { LogBeside } from './log-application-beside.js'
import { LogBoot } from './log-application-boot.js'
import { LogChangeNotices } from './log-application-change-notices.js'
import { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import { LogCircles } from './log-application-circles.js'
import { LogContentStore } from './log-application-content.js'
import { LogDevices } from './log-application-devices.js'
import { LogDraftDesk } from './log-application-drafts.js'
import { LogEntering } from './log-application-entering.js'
import { LogFamilyFacts } from './log-application-family.js'
import { LogGroupKeys } from './log-application-group-keys.js'
import { LogHostDesk } from './log-application-hosts.js'
import { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import { LogOperations } from './log-application-operations.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import { LogOutbox } from './log-application-outbox.js'
import { LogPageSettings } from './log-application-page-settings.js'
import { LogPeers } from './log-application-peers.js'
import { LogRecoveryDesk } from './log-application-recovery.js'
import { LogRemovals } from './log-application-removals.js'
import { LogRights } from './log-application-rights.js'
import { LogRules } from './log-application-rules.js'
import { LogShowing } from './log-application-showing.js'
import { LogSignalStream } from './log-application-signal-stream.js'
import { LogLiveSignals } from './log-application-signals.js'
import { LogStatusFeed } from './log-application-status.js'
import { LogSync } from './log-application-sync.js'
import { LogViews } from './log-application-views.js'
import { LogVoting } from './log-application-voting.js'
import { LogWithdrawals } from './log-application-withdrawals.js'
import { LogWrites } from './log-application-writes.js'
import type { LogApplicationSession } from './log-application.js'
import type { LogBuiltinHints } from './log-builtin-hints.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'

/** What an application session has before its parts. */
export interface ApplicationBase {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly cas: ContentAddressedStore
  readonly options: OpenLogApplicationOptions
  readonly life: LogLife & { closed: boolean }
  readonly clock: () => number
  readonly due: DueWork
  readonly intervalMs: number
  readonly builtins: BuiltinRuntime
  /** Known once the session opened. */
  hints: LogBuiltinHints | null
}

/** The parts of an application session. Each names in its own interface (`…Parts`) what of the others it uses. */
export interface ApplicationParts extends ApplicationBase {
  readonly content: LogContentStore
  readonly peers: LogPeers
  readonly views: LogViews
  readonly operations: LogOperations
  readonly writes: LogWrites
  readonly drafts: LogDraftDesk
  readonly signals: LogLiveSignals
  readonly stream: LogSignalStream
  readonly notices: LogChangeNotices
  readonly groups: LogGroupKeys
  readonly delivery: LogKeyDelivery
  readonly circles: LogCircles
  readonly starts: LogCheckpointStarts
  readonly boot: LogBoot
  readonly publishing: LogCheckpointPublishing
  readonly showing: LogShowing
  readonly sync: LogSync
  readonly voting: LogVoting
  readonly hosts: LogHostDesk
  readonly beside: LogBeside
  readonly outbox: LogOutbox
  readonly authority: LogAuthorityWriter
  readonly rights: LogRights
  readonly removals: LogRemovals
  readonly settings: LogPageSettings
  readonly rules: LogRules
  readonly devices: LogDevices
  readonly entering: LogEntering
  readonly recovery: LogRecoveryDesk
  readonly withdrawals: LogWithdrawals
  readonly family: LogFamilyFacts
  readonly status: LogStatusFeed
}

/** Make the parts. Each gets this one object: none may use another before all are there, so not in its constructor. */
export function applicationParts(base: ApplicationBase): ApplicationParts {
  const parts = base as { -readonly [K in keyof ApplicationParts]: ApplicationParts[K] }
  parts.content = new LogContentStore(parts)
  parts.peers = new LogPeers(parts)
  parts.views = new LogViews(parts)
  parts.operations = new LogOperations(parts)
  parts.writes = new LogWrites(parts)
  parts.drafts = new LogDraftDesk(parts)
  parts.signals = new LogLiveSignals(parts)
  parts.stream = new LogSignalStream(parts)
  parts.notices = new LogChangeNotices(parts)
  parts.groups = new LogGroupKeys(parts)
  parts.delivery = new LogKeyDelivery(parts)
  parts.circles = new LogCircles(parts)
  parts.starts = new LogCheckpointStarts(parts)
  parts.boot = new LogBoot(parts)
  parts.publishing = new LogCheckpointPublishing(parts)
  parts.showing = new LogShowing(parts)
  parts.sync = new LogSync(parts)
  parts.voting = new LogVoting(parts)
  parts.hosts = new LogHostDesk(parts)
  parts.beside = new LogBeside(parts)
  parts.outbox = new LogOutbox(parts)
  parts.authority = new LogAuthorityWriter(parts)
  parts.rights = new LogRights(parts)
  parts.removals = new LogRemovals(parts)
  parts.settings = new LogPageSettings(parts)
  parts.rules = new LogRules(parts)
  parts.devices = new LogDevices(parts)
  parts.entering = new LogEntering(parts)
  parts.recovery = new LogRecoveryDesk(parts)
  parts.withdrawals = new LogWithdrawals(parts)
  parts.family = new LogFamilyFacts(parts)
  parts.status = new LogStatusFeed(parts)
  return parts
}

/** What the log session says, to the parts it concerns. Returns how to stop. */
export function applicationEvents(parts: ApplicationParts): () => void {
  const { session, life, sync, views, operations, writes, drafts, delivery, hosts, status, entering, voting, removals } = parts
  const emit = (): void => { if (!life.closed) status.emit_() }
  session.renewChanges = () => removals.renewChanges_()
  session.setHostFaultListener(fault => { hosts.noteFault_(fault) })
  const stops = [
    () => { session.setHostFaultListener(null) },
    session.onChange((domains, source) => {
      sync.stateMoved_()
      views.changed_(domains, source)
      drafts.moved_()
      operations.wakeFinal_()
      operations.wakeFolded_()
      writes.recheckSoon_()
      // What became final of the authority may refuse a member this device already gave a key
      if (domains.includes(AUTHORITY_DOMAIN)) delivery.lookAtKeys_()
    }),
    // Authority a link brought, and keys a link handed over, take effect here at once: no sync.
    // Whichever way either came, this device may owe somebody a key now
    session.onPeerFacts(event => {
      voting.entriesCame_()
      if (event.domain !== AUTHORITY_DOMAIN || life.closed) return
      // Also when something other than this session's own sync pulled it (`LogSession.syncWithHost`). A
      // join says it with its sync: said before, it opens the signal stream, whose catch-up the
      // join's sync would find under way and wait for before it starts its own
      if (event.source === 'peer' || (sync.running_ === null && entering.joinsUnderWay_ === 0)) status.emit_()
      delivery.lookAtKeys_(event.source === 'peer', event.source === 'author' || event.copies.some(copy => session.isOwnEntry(event.domain, copy)))
    }),
    session.onPeerKeys(() => { status.emit_(); delivery.lookAtKeys_() }),
    session.onGivenUp(entries => { void writes.followGivenUp_(entries).catch(() => undefined) }),
    // A wrong root shows in the status at once, not at the next sync, and attributes the fault to the serving/signing host
    session.onWrongRoot(wrong => { hosts.onWrongRoot_(wrong); emit() }),
    session.onUnsavedFold(emit),
    // A fold that stops may be all that happens: no sync follows it on a page that is offline or quiet
    session.onInterrupted(emit),
  ]
  return () => { for (const stop of stops) stop() }
}
