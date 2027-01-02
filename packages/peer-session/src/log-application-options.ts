import { assertDeriveOptions } from './log-derive-options.js'
import type { LogHostsOptions } from './log-host-choice.js'
import type { LogPeersOptions } from './log-peer-mesh.js'
import type { BootResponse, DomainLogGenesis, GroupLockbox, LogPrincipalIdentity, LogServiceApi, LogSessionOptions } from './log-session.js'
import type { LogSignalSiblingsFactory } from './log-signals.js'
import type { TopicAffinityOptions } from './log-topic-affinity.js'
import type { PictureQuestion, PictureSet } from './picture.js'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'
import type { ProcessWorkers } from '@chronolog/materializer/process-workers'
import type { ReducerHost } from '@chronolog/materializer/reducer-host'
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'

const OPEN_LOG_APPLICATION_OPTIONS = optionKeys<OpenLogApplicationOptions>()([
  'genesis', 'begins', 'identity', 'orderingKey', 'gatherMs', 'validates', 'engine', 'tagsFrom', 'host', 'store', 'signing', 'cas', 'reducerHost', 'processWorkers', 'finalityJets', 'builtins', 'prefetch', 'idlePrefetch', 'residentTopics', 'topicAffinity',
  'derive', 'syncIntervalMs', 'now', 'writeTarget', 'checkpoints', 'firstQueries', 'onPictures', 'peers', 'presence', 'bootAuthenticated', 'deferSync', 'lockboxes', 'preloadedBoot', 'hosts',
])

const CHECKPOINT_OPTIONS = optionKeys<NonNullable<OpenLogApplicationOptions['checkpoints']>>()(['trust', 'publishEvery', 'quietMs', 'minIntervalMs', 'serviceWaitMs', 'checkAfterMs', 'checkEntries'])

const PEERS_OPTIONS = optionKeys<LogPeersOptions>()([
  'ice', 'createPeerConnection', 'endpoint', 'timeoutMs', 'lingerMs', 'retry',
])

const PEERS_RETRY_OPTIONS = optionKeys<NonNullable<LogPeersOptions['retry']>>()(['baseMs', 'maxMs'])

const PRESENCE_OPTIONS = optionKeys<NonNullable<OpenLogApplicationOptions['presence']>>()(['ttlMs', 'siblings'])

const HOSTS_OPTIONS = optionKeys<LogHostsOptions>()(['also', 'patienceMs', 'checkAfterMs'])

/** Refuse `LogApplicationSession.open` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
export function assertOpenLogApplicationOptions(options: OpenLogApplicationOptions): void {
  const where = 'LogApplicationSession.open'
  assertKnownOptions(options, OPEN_LOG_APPLICATION_OPTIONS, where)
  assertDeriveOptions(options.derive, `${where} derive`)
  assertKnownOptions(options.checkpoints, CHECKPOINT_OPTIONS, `${where} checkpoints`)
  assertKnownOptions(options.peers, PEERS_OPTIONS, `${where} peers`)
  assertKnownOptions(options.peers?.retry, PEERS_RETRY_OPTIONS, `${where} peers.retry`)
  assertKnownOptions(options.presence, PRESENCE_OPTIONS, `${where} presence`)
  assertKnownOptions(options.hosts, HOSTS_OPTIONS, `${where} hosts`)
}

export interface OpenLogApplicationOptions {
  readonly genesis: DomainLogGenesis
  /** The log's first entries, where this device just made it and no host has it yet (`LogSessionOptions.begins`). */
  readonly begins?: LogSessionOptions['begins']
  readonly identity: LogPrincipalIdentity
  /** The key this session orders with (`LogSessionOptions.orderingKey`). */
  readonly orderingKey?: LogSessionOptions['orderingKey']
  readonly gatherMs?: LogSessionOptions['gatherMs']
  /** Whether this device votes where members vote while they are there; `validate` changes it later. */
  readonly validates?: LogSessionOptions['validates']
  /** From how many voters on votes go by tag (`LogSessionOptions.tagsFrom`). */
  readonly tagsFrom?: LogSessionOptions['tagsFrom']
  readonly engine?: LogSessionOptions['engine']
  readonly host?: LogServiceApi | null
  /** The device's store: session state and content (programs, SQLite pages). */
  readonly store: BytesStore
  /** What `orderingKey` signed (`LogSessionOptions.signing`): give it wherever that key settles a domain's batches, alone or in a committee. */
  readonly signing?: LogSessionOptions['signing']
  /** Content store (defaults to one over `store`). */
  readonly cas?: ContentAddressedStore
  /**
   * Where reducer calls and derivation runs go (docs/KERNEL_WORKER.md). Default:
   * `defaultReducerHost()`, the tab owner's reducer worker pool in a browser page Worker
   * (`serveTabWorkerOwner`), else the same host on its in-process endpoint. Pass
   * `createNodeReducerHostAt(...)` for worker threads in Node.
   */
  readonly reducerHost?: ReducerHost
  /**
   * Process workers for off-thread CAS hashing/compression, module emission, and parallel WASI processes. A reducer
   * worker starts its own; these serve a `reducerHost` default without worker threads (Node).
   */
  readonly processWorkers?: ProcessWorkers
  /** The registry finality verifier jets are asked from first (`LogSessionOptions.finalityJets`). */
  readonly finalityJets?: LogSessionOptions['finalityJets']
  /**
   * The device's heavy builtins (`chronolog:sqlite`), loaded when a program
   * first needs one or a hint asks (docs/PERFORMANCE.md, "Lazy builtins"). Default:
   * `createBuiltinRuntime()`.
   * One runtime may serve every session of a page's worker.
   */
  readonly builtins?: BuiltinRuntime
  /**
   * Builtins this page is known to use (`['chronolog:sqlite']` for a SQL page): their code loads at
   * low priority while the session boots. `false` turns every prefetch hint off (declared, recent
   * and the service's); loads a program needs still happen.
   */
  readonly prefetch?: readonly string[] | false
  /** Idle prefetch (`LogSessionOptions.idlePrefetch`): its budget and data saver. `prefetch: false` turns it off. */
  readonly residentTopics?: readonly string[]
  /** Per-topic interest group & sparing background update configuration (`app.interests`). */
  readonly topicAffinity?: TopicAffinityOptions
  readonly idlePrefetch?: LogSessionOptions['idlePrefetch']
  /** Who this device believes about derivations (`chronolog:derive`), and where it runs them (`LogSessionOptions.modules.derive`). */
  readonly derive?: NonNullable<LogSessionOptions['modules']>['derive']
  /** Background sync period while online (default 2 s); 0 syncs only on writes and `sync()`. */
  readonly syncIntervalMs?: number
  /** Other hosts that keep the log, for a device that hasn't read yet which ones it lists (`HostChoice`). */
  readonly hosts?: LogHostsOptions
  readonly now?: () => number
  /**
   * Where writes go by default (`LogSubmission.target`): `family` writes every public-domain
   * command so the log's copies can follow it and merge back (private domains stay `log`).
   */
  readonly writeTarget?: 'log' | 'family'
  /**
   * Checkpoints, the default way into a log: an empty domain starts from the newest checkpoint
   * claimed by an owner or admin of the log and fetches only what came after it (`trust:
   * 'admins'`, the default); `'none'` replays every domain from the genesis (Paranoid pages).
   * `publishEvery`: an owner or admin device publishes a checkpoint of a domain once that many
   * facts settled past the last one (default 256; 0 never), or once the runs of fewer took long
   * (`CHECKPOINT_TAIL_FUEL`), once many votes did
   * (`CHECKPOINT_VOTES`), or once any did and nothing more for `quietMs` (default 15 s) and the last
   * one is five minutes old (`CHECKPOINT_RENEW_MS`), so a small page has one too. An invitation, and a key sealed to a new device, wait for no quiet. `minIntervalMs` also spaces
   * publications by elapsed time (default 0); a withdrawal does not wait, and neither does a tail
   * of `CHECKPOINT_TAIL_BOUND` times `publishEvery` settled facts, so a busy domain's readers never
   * fold more than that after its last checkpoint, however long the interval. What the interval
   * held back is published when it ends, with or without another write.
   * `serviceWaitMs`: how long an empty domain waits for the service's checkpoint (default 10 s).
   * While the service does not answer (a failed boot, or none within the wait), the device asks its
   * linked peers for the checkpoints they offer and installs one through the same checks; once the
   * wait is over and its linked peers were asked, it reads the domain from them whatever they offer.
   * `checkAfterMs`, `checkEntries`: so long after it opened, a device that took states on others' signatures reads the
   * entries under them and checks them itself (`LogSession.checkBases`, default 10 s), if they are no more than that many
   * (default `CHECK_ENTRIES`; 0 never). What it shows doesn't wait for that; what it finds wrong is in `status.wrongRoots`.
   */
  readonly checkpoints?: { readonly trust?: 'admins' | 'none'; readonly publishEvery?: number; readonly quietMs?: number; readonly minIntervalMs?: number; readonly serviceWaitMs?: number; readonly checkAfterMs?: number; readonly checkEntries?: number }
  /**
   * What the page asks right after it opened, in its own words and so the same on every device. A checkpoint this
   * device publishes brings the parts of the state these queries read before all others, and a picture of the answers. A wrong list costs a new device time and nothing else.
   */
  readonly firstQueries?: readonly PictureQuestion[]
  /** Called with the pictures beside the checkpoints this device is about to start from, checked: what the page draws until it has the state (`openPictures`). */
  readonly onPictures?: (set: PictureSet) => void
  /**
   * Run the peer mesh: link online readers directly (WebRTC) and carry facts and signals over the
   * links (`log-peer-mesh.ts`). `ice` is the page's ICE input (an `RTCConfiguration`, or a function
   * returning one per dial, e.g. from the host's ICE endpoint); a session in a Worker passes the
   * page's `endpoint`. Off by default. See docs/PAGE_PEERS.md.
   */
  readonly peers?: LogPeersOptions
  /**
   * Presence (`app.presence`): how long a published state lives (default 30 s; refreshed every third
   * of it). `siblings`: the channel this session's signals and presence reach the device's other
   * sessions on this machine by (tabs of a browser profile; default the platform's
   * `BroadcastChannel`, null for none).
   */
  readonly presence?: { readonly ttlMs?: number; readonly siblings?: LogSignalSiblingsFactory | null }
  /**
   * Whether cold `boot` is signed (default `true`). Pass `false` for a brand-new
   * anonymous device opening a public page so its initial cold boot uses cacheable GET.
   */
  readonly bootAuthenticated?: boolean
  /**
   * When `true`, skip the eager initial `#kick(0)` sync during `open()` (e.g. when the caller
   * immediately calls `join()` on a private log so it does not fire a doomed pre-join `boot` +
   * `standing` round-trip before `selfAdmit`).
   */
  readonly deferSync?: boolean
  /** The keys that came with this device's join (`LogEntered.lockboxes`), where it joined before it opened the log. */
  readonly lockboxes?: readonly GroupLockbox[]
  /** Optional first boot answer piggybacked onto `LogEntrance.join(..., boot)` so opening skips a duplicate `/boot` RTT. */
  readonly preloadedBoot?: BootResponse
}
