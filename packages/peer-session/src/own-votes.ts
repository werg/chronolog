/**
 * This key's votes on a domain (docs/ENTRY_FORMAT.md §6, §11): one chain, one vote after another. Two
 * votes after the same one prove a lie and cost the key its vote, so each is in the journal before
 * anybody sees it, and after a crash the same one goes out first.
 *
 * What a vote says is the callers' business. Those that ask while one is being written share the next,
 * and its signature.
 */
import { principalIdSync, bytesToHex, hexToBytes, sameStep, type StepName } from '@chronolog/canonical'
import { decodeAnyEntry, encodeEntry, encodeSentEntry, entryContents, entryCopy, entryId, entryRoot, MAX_ENTRY_PARTS, readVote, sealEntries, voteParts, type EntryHead, type EntryPart, type EntrySeal, type EntrySealing, type Vote } from '@chronolog/kernel'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { CommitteeClock } from './clock.js'
import { votesDomain } from './entry-log.js'

export interface OwnVote {
  /** The entry's id, in hex. */
  readonly id: string
  readonly atMs: number
}


/** A vote with these parts, signed, or for now without its signature. `seal` is asked first, since the signature is over the sealed copy; without it, or where it gives null, the vote is open. */
export async function signVote(key: OwnVotesOptions['key'], head: EntryHead, parts: readonly EntryPart[], seal?: OwnVotesHost['seal'], signed = true): Promise<{ readonly id: Uint8Array; readonly copy: Uint8Array; readonly entry: Uint8Array }> {
  const seed = crypto.getRandomValues(new Uint8Array(32)), root = entryRoot(seed, parts), id = entryId(head, root)
  const sealing = await seal?.(entryContents(seed, parts), head, root) ?? null, copy = entryCopy(id, sealing), by = signed ? sealEntries([copy], key.signingSeed)[0]! : null
  return { id, copy, entry: sealing === null ? encodeEntry({ head, seed, parts, seal: by }) : encodeSentEntry({ head, root, content: null, sealing, seal: by }) }
}

export interface OwnVotesHost {
  /**
   * Every vote of this key dated `atMs` or later that this device holds, wherever it came from, also
   * those whose vote before is missing: an old copy of this device sees them first. Only those whose
   * signature was right, or anybody could stop this key.
   */
  heldFrom(atMs: number): readonly OwnVote[]
  /** Whether the votes held prove that this key signed two after the same one. */
  forked(): boolean
  /** Store it and give it to the others: resolves once it is stored. The same vote may come again. `entry` is sealed where `seal` seals (`encodeSentEntry`), else open (`encodeEntry`). */
  give(vote: OwnVote & { readonly entry: Uint8Array }): Promise<void>
  /** Seal a vote's contents for the readers of a private domain. Without it, or where it gives null, votes are open. A signature is over the sealed copy, so this comes first. */
  seal?(contents: Uint8Array, head: EntryHead, root: Uint8Array): Promise<EntrySealing | null>
  /** The log's last step as this device knows it, `NO_STEP` before the first. */
  under(): StepName
  /** Whether a vote that only names what comes next may go out with tags alone, to be signed later (`OwnVotes.show`). Everything else somebody may have to show to others. */
  tags?(): boolean
  /** Resolves when nothing here can be old: once the others were heard after a start or a sleep. Asked before every vote. */
  ready?(): Promise<void>
}

export interface OwnVotesOptions {
  readonly logId: string
  readonly domain: string
  readonly key: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
  /** Opened for the log and this key; one for all of its domains. */
  readonly journal: ProtocolStepJournal
  readonly host: OwnVotesHost
  readonly clock: CommitteeClock
}

/**
 * Parts for the next vote; null when by now there is nothing to say. It is asked when the vote is written, with
 * that vote's date, and asked again for the one after if its parts don't fit with the others'. So it changes
 * nothing itself: what was said counts once `vote()` answers. A root without `under` is one under the log's last step.
 */
export type SayVote = (atMs: number) => Partial<Vote> | null

interface Asked { readonly say: SayVote; readonly bare: boolean; readonly done: (vote: OwnVote | null) => void; readonly failed: (err: unknown) => void }

/** Codes after which this key signs nothing here any more: its journal can't answer for it. */
const OVER = /^CONSENSUS_(FENCED|JOURNAL|SAFETY|SIGNED_ELSEWHERE)/u

/** So long a vote waits for the clock to pass the date of the last one. A clock that was set back further says nothing for now, and holds nobody up. */
const DATE_WAIT_MS = 1_000
/** So long after a vote that couldn't be given somebody tries again. */
export const VOTE_AGAIN_MS = 1_000
/** A timer may ring a little early, or stand still as its clock does. */
const DATE_WAITS = 3

export class OwnVotes {
  /** This key's id as an author, as votes name it. */
  readonly self: Uint8Array
  readonly #options: OwnVotesOptions
  readonly #votes: string
  readonly #clock: CommitteeClock
  #asked: Asked[] = []
  #writing: Promise<void> | null = null
  #last: OwnVote | null = null
  #error: string | null = null
  #closed = false
  #wait: (() => void) | null = null
  #trouble: string | null = null
  /** Its votes that no signature stands for yet, the oldest first. Of open ones the last is enough, since it names those before it. */
  #bare: readonly BareVote[] = []
  #showing: Promise<void> = Promise.resolve()

  private constructor(options: OwnVotesOptions) {
    this.#options = options
    this.#votes = votesDomain(options.domain)
    this.#clock = options.clock
    this.self = principalIdSync(options.key.publicKey)
  }

  /** Compares the journal with the votes held, and gives out a vote that was signed and not sent. */
  static async open(options: OwnVotesOptions): Promise<OwnVotes> {
    const votes = new OwnVotes(options)
    await votes.#options.host.ready?.()
    await votes.#look(true)
    return votes
  }

  /** The last vote signed here; why no other ever will be (`error`); and why that one isn't stored yet (`trouble`). */
  status(): { readonly last: OwnVote | null; readonly error: string | null; readonly trouble: string | null } { return { last: this.#last, error: this.#error, trouble: this.#trouble } }

  /**
   * One vote with what `say` gives; the answer is that vote once it is stored and on its way, or null if there was nothing to say, or the clock is behind the last one.
   * `bare`: it may go without a signature for now, since the caller sees to one (`unsigned`, `show`).
   */
  vote(say: SayVote, bare = false): Promise<OwnVote | null> {
    return new Promise((done, failed) => {
      if (this.#closed || this.#error !== null) { failed(new Error(this.#error ?? 'OWN_VOTES_CLOSED')); return }
      this.#asked.push({ say, bare, done, failed })
      this.#writing ??= this.#write()
    })
  }

  /** The votes that no signature stands for yet. */
  get unsigned(): readonly BareVote[] { return this.#bare }
  /** A signature stands for these now (`Vote.signs`). */
  signed(votes: readonly BareVote[]): void { this.#bare = this.#bare.filter(vote => !votes.includes(vote)) }

  /** Sign now what has no signature yet. The votes are the same, and go out again. */
  show(): Promise<void> {
    const run = this.#showing.then(async () => {
      await this.#writing
      const bare = this.#bare
      if (bare.length === 0 || this.#error !== null) return
      const seals = sealEntries(bare.map(({ copy }) => copy), this.#options.key.signingSeed)
      for (const [i, vote] of bare.entries()) await this.#options.host.give({ id: vote.id, atMs: vote.atMs, entry: withSeal(vote.entry, seals[i]!) })
      this.signed(bare)
    })
    this.#showing = run.catch(() => undefined)
    return run
  }

  /** What is being written is finished first. */
  async close(): Promise<void> {
    this.#closed = true
    this.#wait?.()
    await this.#writing
  }

  /** Whether this journal still speaks for the key. Throws, for good, when the votes held show that it doesn't. */
  async #look(first = false): Promise<void> {
    const { journal, host, domain } = this.#options
    try {
      if (host.forked()) { await journal.lose(); throw new Error('CONSENSUS_SIGNED_ELSEWHERE: two votes of this key follow the same one') }
      const signed = await journal.last(domain, 'entry'), held = [...host.heldFrom(signed?.n ?? 0)].sort((a, b) => a.atMs - b.atMs)
      let last = signed === null ? null : { id: signed.id, atMs: signed.n }
      // Whether it was shown since isn't in the journal, and showing it twice does no harm
      if (signed !== null && first && decodeAnyEntry(signed.bytes).seal === null) this.#bare = [bareVote({ id: signed.id, atMs: signed.n }, signed.bytes)]
      // Signed here, and not among the votes held: maybe nobody has it
      if (signed !== null && !held.some(v => v.id === signed.id)) {
        await host.give({ id: signed.id, atMs: signed.n, entry: signed.bytes })
        held.unshift({ id: signed.id, atMs: signed.n })
      }
      for (const { id, atMs } of held) {
        await journal.settled({ domain, kind: 'entry', n: atMs }, id)
        last = { id, atMs }
      }
      this.#last = last
    } catch (err) { throw this.#over(err) }
  }

  #over(err: unknown): unknown {
    const message = err instanceof Error ? err.message : String(err)
    if (OVER.test(message)) this.#error ??= message
    return err
  }

  async #write(): Promise<void> {
    // Whoever asks in the same moment shares the vote
    await Promise.resolve()
    while (this.#asked.length > 0) {
      let taken: readonly Asked[] = []
      try {
        const at = await this.#date()
        if (at === null) { for (const { done } of this.#asked.splice(0)) done(null); continue }
        const { asked, parts, signed } = this.#take(at)
        taken = asked
        const vote = parts === null ? null : await this.#sign(at, parts, signed)
        for (const { done } of asked) done(vote)
      } catch (err) {
        this.#over(err)
        if (taken.length === 0 || this.#error !== null) { taken = [...taken, ...this.#asked]; this.#asked = [] }
        for (const { failed } of taken) failed(err)
      }
    }
    this.#writing = null
  }

  async #pause(ms: number): Promise<void> {
    if (this.#closed) throw new Error('OWN_VOTES_CLOSED')
    await new Promise<void>(resolve => {
      const stop = this.#clock.after(ms, resolve)
      this.#wait = () => { stop(); resolve() }
    })
    this.#wait = null
    if (this.#closed) throw new Error('OWN_VOTES_CLOSED')
  }

  /**
   * The next vote's date, right after a look at what is held, or null where the clock is behind the last one's: no two have the same,
   * and none is dated ahead. After a short wait it looks again: what came in meanwhile may show another process with this key.
   */
  async #date(): Promise<number | null> {
    if (this.#closed) throw new Error('OWN_VOTES_CLOSED')
    for (let waits = 0; ; waits++) {
      await this.#options.host.ready?.()
      await this.#look()
      const now = Math.floor(this.#clock.now()), after = this.#last?.atMs ?? -1
      if (now > after) return now
      if (after + 1 - now > DATE_WAIT_MS || waits === DATE_WAITS) return null
      await this.#pause(after + 1 - now)
    }
  }

  /** Those asked, in their order, as long as what they say makes one vote; `parts` is null if they have nothing to say. */
  #take(at: number): { readonly asked: readonly Asked[]; readonly parts: readonly EntryPart[] | null; readonly signed: boolean } {
    const asked: Asked[] = []
    const under = this.#options.host.under()
    let vote: Partial<Vote> = {}, parts: readonly EntryPart[] | null = null
    const partsOf = (one: Partial<Vote>): readonly EntryPart[] | null => {
      const all: EntryPart[] = [['after', this.#last === null ? null : hexToBytes(this.#last.id)], ...voteParts({ ...one, under: stepOf(one) ?? under })]
      return all.length <= MAX_ENTRY_PARTS && readVote({ domain: this.#votes, at }, all) !== null ? all : null
    }
    while (this.#asked.length > 0) {
      const next = this.#asked[0]!
      let said: Partial<Vote> | null
      try {
        said = next.say(at)
        // The step alone says nothing
        if (said !== null && voteParts(said).length === 1) said = null
        if (said !== null && (said.root ?? null) !== null) said = { ...said, under: stepOf(said) ?? under }
        // It would say nothing to anybody, and still take its place in the chain
        if (said !== null && partsOf(said) === null) throw new Error('OWN_VOTE_INVALID: these parts make no vote')
      } catch (err) { this.#asked.shift(); next.failed(err); continue }
      if (said !== null) {
        const both = together(vote, said), all = both === null ? null : partsOf(both)
        if (all === null) break
        vote = both!
        parts = all
      }
      this.#asked.shift()
      asked.push(next)
    }
    return { asked, parts, signed: !asked.every(one => one.bare) && (!namesOnly(vote) || this.#options.host.tags?.() !== true) }
  }

  async #sign(at: number, parts: readonly EntryPart[], signed: boolean): Promise<OwnVote> {
    const { journal, host, logId, domain, key } = this.#options
    const head: EntryHead = { log: hexToBytes(logId), domain: this.#votes, by: this.self, at }
    const place = { domain, kind: 'entry', n: at } as const
    const { id, bytes: entry } = await journal.sign(place, async () => {
      const { id, entry } = await signVote(key, head, parts, (...given) => host.seal?.(...given) ?? Promise.resolve(null), signed)
      return { id: bytesToHex(id), bytes: entry }
    })
    const vote = this.#last = { id, atMs: at }
    this.#bare = signed ? this.#bare.filter(({ open }) => !open) : [...this.#bare.filter(({ open }) => !open), bareVote(vote, entry)]
    // It stands in the journal: until it is stored, nothing else follows it, and nobody is told that it failed
    for (let wait = 1_000; ; wait = Math.min(2 * wait, 60_000)) {
      try { await host.give({ ...vote, entry }); break } catch (err) { this.#trouble = err instanceof Error ? err.message : String(err) }
      await this.#pause(wait)
    }
    this.#trouble = null
    await journal.settled(place, id)
    return vote
  }
}

/** Whether a vote does nothing but name what comes next in some topics. */
const namesOnly = ({ places = [], list = [], also = [], agreements = [], closed = null, root = null, came = null, signs = [], seen = [] }: Partial<Vote>): boolean =>
  places.length > 0 && signs.length + list.length + also.length + agreements.length + seen.length === 0 && closed === null && root === null && came === null

/** A vote that went out without its signature. `open`: anybody can read which vote it names by `after`. */
export interface BareVote extends OwnVote { readonly entry: Uint8Array; readonly copy: Uint8Array; readonly open: boolean }
function bareVote(vote: OwnVote, entry: Uint8Array): BareVote {
  const sent = decodeAnyEntry(entry), sealed = 'sealing' in sent
  return { ...vote, entry, copy: entryCopy(hexToBytes(vote.id), sealed ? sent.sealing : null), open: !sealed }
}
function withSeal(bytes: Uint8Array, seal: EntrySeal): Uint8Array {
  const entry = decodeAnyEntry(bytes)
  return 'sealing' in entry ? encodeSentEntry({ ...entry, seal }) : encodeEntry({ ...entry, seal })
}

/** The step a vote has to be given under, or null where any will do. */
const stepOf = (vote: Partial<Vote>): StepName | null => vote.under ?? vote.places?.[0]?.under ?? vote.agreements?.[0]?.under ?? null

/** Two votes as one, or null: each value that isn't a list stands in a vote once, and all of it is given under one step. */
function together(a: Partial<Vote>, b: Partial<Vote>): Partial<Vote> | null {
  const seen = [...a.seen ?? [], ...b.seen ?? []], closed = a.closed ?? null, root = a.root ?? null, step = stepOf(a), other = stepOf(b), under = step ?? other
  if ((closed !== null && (b.closed ?? null) !== null) || (root !== null && (b.root ?? null) !== null) || ((a.came ?? null) !== null && (b.came ?? null) !== null) || ((a.seen?.length ?? 0) > 0 && (b.seen?.length ?? 0) > 0) || (step !== null && other !== null && !sameStep(step, other))) return null
  const once = <T>(values: readonly T[], id: (value: T) => Uint8Array): T[] => [...new Map(values.map(value => [bytesToHex(id(value)), value])).values()]
  return {
    list: once([...a.list ?? [], ...b.list ?? []], l => l.copy), also: once([...a.also ?? [], ...b.also ?? []], id => id),
    places: [...a.places ?? [], ...b.places ?? []], agreements: [...a.agreements ?? [], ...b.agreements ?? []],
    closed: closed ?? b.closed ?? null, root: root ?? b.root ?? null, came: a.came ?? b.came ?? null, seen, signs: once([...a.signs ?? [], ...b.signs ?? []], copy => copy), ...under === null ? {} : { under },
  }
}
