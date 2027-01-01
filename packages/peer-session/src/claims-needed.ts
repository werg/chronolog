/**
 * When what a device ran is claimed, by which device, and who waits for that. A write goes out before its programs run (`authorCommand`), and whoever is there and can
 * compute runs them at the same time: nobody waits, and no claim is needed. One gains from a claim who can't run them, would have to fetch the program, or computes
 * slowly: it says so (`LOG_CLAIMS_TOPIC`, a live signal that is never in the log). The others are those who come later: for them the last device that is there claims
 * what nobody claimed, all of it in one entry. No option says any of this: it follows from who is there, who asks and what the log allows.
 *
 * None of it decides what a claim counts for. Whoever says something wrong costs the others an entry or a wait that has an end.
 */
import { takeOldest, type PrincipalId } from '@chronolog/canonical'
import type { DerivationAnswer } from '@chronolog/materializer/derivation-table'

/** What a device that waits for claims says of itself. */
export interface ClaimAsk {
  /** Whether it could run them itself. One that runs nothing waits until they are claimed, so their size doesn't matter. */
  readonly runs: boolean
  /** How many have to claim alike before it takes an answer. */
  readonly signers: number
  /** Whose claims it takes; null: everybody's. */
  readonly of: readonly string[] | null
}

/** The others, as this device sees them now. */
export interface ClaimPeers {
  /** The other devices that are there; null where this device can't know. */
  online(): ReadonlySet<PrincipalId> | null
  /** Tell all who are there that this device waits for claims. */
  ask(ask: ClaimAsk): void
}

/** An ask names no more devices than this. */
const MOST_NAMED = 16

/** What to ask under a policy that takes the claims of `trusted`: of them it names those who are there first. */
export function claimAsk(runs: boolean, signers: number, trusted: '*' | ReadonlySet<string>, online: ReadonlySet<string> | null): ClaimAsk {
  const there = (id: string): number => online?.has(id) === true ? 0 : 1
  return { runs, signers, of: trusted === '*' ? null : [...trusted].sort((a, b) => there(a) - there(b)).slice(0, MOST_NAMED) }
}

/** An ask as it came; null where it is none. */
export function readClaimAsk(payload: unknown): ClaimAsk | null {
  if (typeof payload !== 'object' || payload === null) return null
  const { runs, signers, of } = payload as Partial<Record<keyof ClaimAsk, unknown>>
  if (typeof runs !== 'boolean' || !Number.isSafeInteger(signers) || (signers as number) < 1) return null
  if (of !== null && !(Array.isArray(of) && of.length <= MOST_NAMED && of.every(id => typeof id === 'string'))) return null
  return { runs, signers: signers as number, of: of as readonly string[] | null }
}

/** So much WebAssembly fuel in a millisecond, or more, is a device that runs everything itself. */
const ABLE_FUEL_PER_MS = 50
/** What takes less than this is run at once, also by a slow device. */
const LONG_MS = 1_000
/** What it may take to ask, to sign a claim and to pass it on. */
const PASSING_MS = 2_000
/** Nobody waits longer: its author may be gone. */
const LONGEST_MS = 120_000

/**
 * For how long to wait for a claim of runs that are expected to compute `fuel` (0: nobody knows), where their author is there to be asked. `cold`: the program would
 * have to be fetched first. `speed`: the fuel this device computes in a millisecond, null where it never measured it. About as long as they would take here.
 */
export function waitsForClaim(fuel: number, speed: number | null, cold: boolean): number {
  const slow = speed !== null && speed < ABLE_FUEL_PER_MS, ms = speed === null ? 0 : fuel / speed
  return cold || (slow && ms >= LONG_MS) ? Math.min(LONGEST_MS, PASSING_MS + ms) : 0
}

/**
 * Runs of a while are claimed in one entry, also when somebody asks. Each entry stays in the log for good: the next one after a claim comes soon, and where
 * more and more follow, each waits twice as long as the one before, up to `CLAIMS_TOGETHER_MOST_MS`.
 */
export const CLAIMS_TOGETHER_MS = 150
export const CLAIMS_TOGETHER_MOST_MS = 1_500
/** Nothing ran for so long, and nobody came: whoever comes later finds all of it claimed. */
export const CLAIMS_QUIET_MS = 15_000
/** Where it never gets quiet. */
export const CLAIMS_LATEST_MS = 300_000
/** Who asked once counts as asking for so long, and doesn't ask again for half of it. */
export const ASKED_MS = 60_000
/** Where the author doesn't answer, one device after the other has so long to: enough to sign a claim and to pass it on. */
export const CLAIM_TURN_MS = 3_000
/** An entry has at most so many claims. */
export const MOST_CLAIMS = 256
/** A device that stays while others are there claims nothing for hours: it remembers so many of its last runs. */
const MOST_OWED = 4096

/** A run that this device made for an entry, and that it could claim. */
export interface OwedRun {
  readonly domain: string
  readonly answer: DerivationAnswer
  /** The entry, and who wrote it. */
  readonly factId: string
  readonly by: PrincipalId
  readonly sinceMs: number
  /** For those who come later: not for an entry of long ago that this device only now read. */
  readonly forLater: boolean
  /** What it came to is more than a device fetches quicker than it runs it (`claimsFor`): only for one that runs nothing. */
  readonly large?: true
}

/** A program that this device built. */
export interface OwedBuild { readonly domain: string; readonly programRef: string; readonly format: string }

/** What goes into claims now, by key. `anySize`: also what is quicker to run than to fetch. */
export interface ClaimsTaken {
  readonly runs: ReadonlyMap<string, OwedRun & { readonly anySize: boolean }>
  readonly builds: ReadonlyMap<string, OwedBuild>
}

export interface OwedClaimsHost {
  readonly id: PrincipalId
  now(): number
  online(): ReadonlySet<PrincipalId> | null
  /** Whether claims of `id` about the runs of others count in this log. */
  mayClaim(id: PrincipalId): boolean
  /** Who claimed `run` alike. */
  claimedBy(run: OwedRun): ReadonlySet<PrincipalId>
}

/** What a device ran and nobody may have claimed yet, and the one rule by which it claims that. */
export class OwedClaims {
  readonly #host: OwedClaimsHost
  readonly #runs = new Map<string, OwedRun>()
  readonly #builds = new Map<string, OwedBuild>()
  readonly #asks = new Map<PrincipalId, { readonly ask: ClaimAsk; readonly from: number; readonly until: number }>()
  /** The first and the last run for later since this device last claimed, or was last left alone. */
  #first: number | null = null
  #last = 0
  #sent = Number.NEGATIVE_INFINITY
  /** How long after that the next claim may go. */
  #together = CLAIMS_TOGETHER_MS
  #alone = true

  constructor(host: OwedClaimsHost) { this.#host = host }

  get size(): number { return this.#runs.size + this.#builds.size }

  ran(key: string, run: Omit<OwedRun, 'sinceMs' | 'large'>): void {
    const before = this.#runs.get(key), { id } = this.#host
    // Two entries may come to one run: of these its own is the one that every device may claim for, the last of them since an earlier one may have been made again
    if (before !== undefined && run.by !== id) return
    if (run.by !== id && !this.#host.mayClaim(id)) return
    const now = this.#host.now()
    if (before === undefined && this.#runs.size >= MOST_OWED) takeOldest(this.#runs)
    this.#runs.set(key, { ...run, forLater: run.forLater || before?.forLater === true, sinceMs: before?.sinceMs ?? now })
    if (before !== undefined) return
    if (run.forLater) { this.#first ??= now; this.#last = now }
    this.#alone = this.#others().size === 0
  }

  built(key: string, build: OwedBuild): void { if (this.#host.mayClaim(this.#host.id)) this.#builds.set(key, build) }

  asked(by: PrincipalId, ask: ClaimAsk): void {
    const now = this.#host.now(), before = this.#asks.get(by)
    this.#asks.set(by, { ask, from: before !== undefined && before.until > now ? before.from : now, until: now + ASKED_MS })
  }

  /** Others came or left. Whoever is left alone waits for the quiet once more: they may be back in a moment. */
  peersChanged(): void {
    const alone = this.#others().size === 0
    if (alone && !this.#alone && this.#first !== null) this.#first = this.#last = this.#host.now()
    this.#alone = alone
  }

  /** When something of it is due; `Infinity`: nobody needs it as things are. */
  dueAt(): number {
    const asks = this.#asking()
    let at = this.#quietAt()
    if (asks.length > 0) for (const run of this.#runs.values()) at = Math.min(at, this.#askedAt(run, asks).at)
    return at
  }

  /**
   * What is due at `atMs`, which is owed no longer. `leaving`: this device goes, and claims now what it would claim once it is quiet or its turn has come,
   * unless it can't know who is there: a script that writes something and ends makes one entry, not two.
   * `all`: whatever is owed and worth sending, needed or not.
   */
  take(atMs: number, { leaving = false, all = false }: { readonly leaving?: boolean; readonly all?: boolean } = {}): ClaimsTaken {
    const { id } = this.#host, asks = this.#asking(), knows = this.#host.online() !== null
    const quiet = this.#others().size === 0 && ((leaving && knows) || atMs >= this.#quietAt())
    const taken: [string, OwedRun & { readonly anySize: boolean }][] = []
    // The newest first: whoever starts from a checkpoint needs no others
    for (const [key, run] of [...this.#runs].reverse()) {
      if (taken.length >= MOST_CLAIMS && !all) break
      const asked = this.#askedAt(run, asks), due = asked.at <= atMs || (leaving && asked.at < Number.POSITIVE_INFINITY)
      const later = quiet && run.forLater && run.large !== true && (run.by === id || knows) && this.#host.claimedBy(run).size === 0
      if ((all && run.large !== true) || due || later) taken.push([key, { ...run, anySize: (due || all) && asked.anySize }])
    }
    for (const [key] of taken) this.#runs.delete(key)
    // A build goes along with runs, and never costs an entry; whoever waits for a run doesn't wait for that too
    const domains = new Set(quiet ? taken.map(([, run]) => run.domain) : []), builds = [...this.#builds].filter(([, build]) => all || domains.has(build.domain))
    for (const [key] of builds) this.#builds.delete(key)
    if (taken.length > 0) {
      const now = this.#host.now()
      this.#together = now - this.#sent < 2 * CLAIMS_TOGETHER_MOST_MS ? Math.min(2 * this.#together, CLAIMS_TOGETHER_MOST_MS) : CLAIMS_TOGETHER_MS
      this.#sent = now
    }
    if (quiet || all) {
      this.#first = null
      for (const [key, run] of this.#runs) if (run.forLater) this.#runs.set(key, { ...run, forLater: false })
    }
    return { runs: new Map(taken.reverse()), builds: new Map(builds) }
  }

  /** What was taken and went into no entry is owed on. `large`: it is more than was worth sending. */
  back(key: string, run: OwedRun, large = false): void {
    if (this.#runs.has(key)) return
    this.#runs.set(key, large ? { ...run, large: true } : run)
    if (run.forLater && !large) { this.#first ??= this.#host.now(); this.#last = Math.max(this.#last, run.sinceMs) }
  }

  #others(): ReadonlySet<PrincipalId> {
    const online = new Set(this.#host.online())
    online.delete(this.#host.id)
    return online
  }

  /** While somebody else is there they run it themselves, and the last one there claims. */
  #quietAt(): number {
    return this.#first === null || this.#others().size > 0 ? Number.POSITIVE_INFINITY : Math.min(this.#last + CLAIMS_QUIET_MS, this.#first + CLAIMS_LATEST_MS)
  }

  #asking(): readonly { readonly ask: ClaimAsk; readonly from: number }[] {
    const now = this.#host.now()
    for (const [by, { until }] of this.#asks) if (until <= now) this.#asks.delete(by)
    return [...this.#asks.values()]
  }

  /** When those who ask for `run` get it from this device. */
  #askedAt(run: OwedRun, asks: readonly { readonly ask: ClaimAsk; readonly from: number }[]): { readonly at: number; readonly anySize: boolean } {
    const { id } = this.#host
    let at = Number.POSITIVE_INFINITY, anySize = false, by: ReadonlySet<PrincipalId> | undefined
    for (const { ask, from } of asks) {
      if ((ask.of !== null && !ask.of.includes(id)) || (run.large === true && ask.runs)) continue
      by ??= this.#host.claimedBy(run)
      if (by.has(id) || [...by].filter(signer => ask.of === null || ask.of.includes(signer)).length >= ask.signers) continue
      at = Math.min(at, Math.max(this.#sent + this.#together, Math.max(from, run.sinceMs) + this.#turn(run.by) * CLAIM_TURN_MS))
      anySize ||= !ask.runs
    }
    return { at, anySize }
  }

  /** How many go before this device: who wrote it, then the others by their ids. Whoever said that it runs nothing is none of them. */
  #turn(by: PrincipalId): number {
    const { id } = this.#host
    if (by === id) return 0
    return [...this.#others()].filter(other => (other === by || other < id) && this.#asks.get(other)?.ask.runs !== false && this.#host.mayClaim(other)).length
  }
}
