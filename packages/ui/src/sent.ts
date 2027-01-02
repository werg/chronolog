/**
 * What somebody sent from this device, each in the words that the Guard had on it as it let it out, and what became of it. Only the Guard's Worker writes here, before anything goes out. So an app
 * can't add to it, leave something out or put it in another order, and a tab can only read it.
 *
 * The words, the time and the order are kept on the device (`Kept`). What became of it is not: the log says that each time (`World.follow`), so that nothing here can be called final that the
 * log doesn't call so.
 */
import type { Reason, Sentence } from './app.js'
import { sameData } from './guard.js'
import { keptInMemory, type Kept } from './kept.js'
import type { Data } from './translate.js'

/** Which entry of a log it is, by its id. `before`: those that it was written as before, and that don't count. `dated`: the time that it has in the log. */
export interface EntryOf { readonly fact: string; readonly before: readonly string[]; readonly dated: number | null }
/**
 * Where an entry stands in its log.
 * - `pending`: this device doesn't know yet what comes of it.
 * - `taken`: the program took it. That can change until it is final. `ends`: whether the log has anybody who makes something final.
 * - `final`: taken, and by the log's own finality that stays so.
 * - `refused`: the program or the log didn't take it. `final`: and that stays so.
 * - `undetermined`: the log went on from a later state before it was decided, and this device can't find out whether it counts.
 */
export type Standing = EntryOf & ({ readonly is: 'pending' | 'undetermined' } | { readonly is: 'taken'; readonly ends: boolean } | { readonly is: 'final' } | { readonly is: 'refused'; readonly final: boolean; readonly ends: boolean; readonly why: string })
/**
 * The same where there is no entry that could be asked about.
 * - `sending`: nobody has answered yet. `looking`: the log is asked.
 * - `not`: it came to no entry, and why. `unknown`: the page was closed before there was an answer, and here is no entry of it.
 * - `elsewhere`: it went where this page can't follow it, and all there is is the answer from there, if it had words.
 */
export type Outcome = Standing | { readonly is: 'sending' | 'looking' | 'unknown' } | { readonly is: 'not'; readonly why: string } | { readonly is: 'elsewhere'; readonly why: string | null }
/** `at`: when the Guard let it out, by this device's clock. `why`: the words of `outcome.why`, in somebody's language if the owner has them so. Its language is empty where nobody says which it is. */
export interface SentEntry { readonly id: string; readonly at: number; readonly sentence: Sentence; readonly outcome: Outcome; readonly why: Reason | null }
/** The newest first. `turn`: counted up, so that a tab doesn't take an older one for what is so now. `log`, `by`: in which log, and by which key. `more`: there are older ones. `lasting`: false if this device can't keep any of it. */
export interface SentPage { readonly turn: number; readonly log: string; readonly by: string; readonly entries: readonly SentEntry[]; readonly more: boolean; readonly lasting: boolean }

/** As it is kept. `said`: what came back, null if it was taken. Absent as long as nobody answered. `words`: the owner's for the same, in the language that it was sent in. */
interface Record_ { readonly id: string; readonly at: number; readonly sentence: Sentence; readonly command: Data; readonly said?: { readonly why: string | null; readonly words: Reason | null } }
interface Followed { standing: Standing | null | undefined; end: (() => void) | null }
/** How many that were sent here can still get an answer. */
const OPEN = 256

/** `follow`: as `World.follow`. `tell`: something of it changed. */
export class SentHere {
  readonly #open = new Map<string, { readonly key: string; record: Record_ }>()
  readonly #followed = new Map<string, Followed>()
  /** Where nothing can be kept, as in some private windows, it is there for as long as this Worker. */
  #memory: Kept | null = null
  #turn = 0
  constructor(
    private readonly app: { readonly logId: string; readonly identity: { readonly id: string } }, private readonly kept: Kept,
    private readonly follow: (id: string, command: Data, tell: (is: Standing | null) => void) => (() => void) | null, private readonly tell: () => void,
  ) {}

  /** By log and by key: two people who use one browser don't see each other's. */
  get #under(): string { return `sent/${this.app.logId}/${this.app.identity.id}/` }
  async #keep<T>(does: (kept: Kept) => Promise<T>): Promise<T> {
    if (this.#memory === null) try { return await does(this.kept) } catch { this.#memory = keptInMemory() }
    return await does(this.#memory)
  }

  /** Before it goes out, so that nothing does that isn't here. */
  async add(id: string, command: Data, sentence: Sentence): Promise<void> {
    const record: Record_ = { id, at: Date.now(), sentence, command }, key = await this.#keep(kept => kept.add(this.#under, JSON.stringify(record)))
    this.#open.set(id, { key, record })
    for (const old of [...this.#open.keys()].slice(0, -OPEN)) this.#open.delete(old)
    this.#follow(record)
    this.tell()
  }

  /** What came back of it, also later. Null: it was taken. */
  async answered(id: string, why: string | null, words: Reason | null): Promise<void> {
    const it = this.#open.get(id)
    if (!it) return
    it.record = { ...it.record, said: { why, words } }
    const { key, record } = it
    await this.#keep(kept => kept.set(key, JSON.stringify(record)))
    // If there is an entry, it is there by now
    if (!this.#followed.get(id)?.standing) this.#follow(record)
    this.tell()
  }

  #follow({ id, command }: Record_): void {
    this.#followed.get(id)?.end?.()
    const it: Followed = { standing: undefined, end: null }
    this.#followed.set(id, it)
    it.end = this.follow(id, command, is => {
      if (this.#followed.get(id) !== it || sameData(it.standing, is)) return
      it.standing = is
      this.tell()
    })
  }

  #shown({ id, at, sentence, said }: Record_): SentEntry {
    const it = this.#followed.get(id), sending = said === undefined && this.#open.has(id)
    const outcome: Outcome = it?.standing ? it.standing : sending ? { is: 'sending' }
      : said !== undefined && it?.end == null ? { is: 'elsewhere', why: said.why }
        : it?.end != null && it.standing === undefined ? { is: 'looking' }
          : said?.why != null ? { is: 'not', why: said.why } : { is: 'unknown' }
    const why = 'why' in outcome ? outcome.why : null
    return { id, at, sentence, outcome, why: why === null ? null : said?.words != null && said.why === why ? said.words : { text: why, lang: '' } }
  }

  async page(most: number): Promise<SentPage> {
    const all = (await this.#keep(kept => kept.last(this.#under, most + 1))).map(([, value]) => JSON.parse(value) as Record_), records = all.slice(0, most)
    for (const record of records) if (this.#followed.get(record.id)?.end == null) this.#follow(record)
    return { turn: ++this.#turn, log: this.app.logId, by: this.app.identity.id, entries: records.map(r => this.#shown(r)), more: all.length > most, lasting: this.#memory === null }
  }

  close(): void { for (const { end } of this.#followed.values()) end?.(); this.#followed.clear() }
}

/** What became of it, in a word and in a sentence. Why not stands beside it (`SentEntry.why`). */
export function outcomeWords(outcome: Outcome): { readonly word: string; readonly says: string } {
  const never = 'Nobody makes anything final in this log, so this never will be.'
  switch (outcome.is) {
    case 'sending': return { word: 'Pending', says: 'It is on its way, and nobody has answered yet.' }
    case 'looking': return { word: 'Pending', says: 'This device is asking its log.' }
    case 'pending': return { word: 'Pending', says: 'This device doesn\u2019t know yet what comes of it.' }
    case 'taken': return outcome.ends ? { word: 'Provisional', says: 'It was taken. Until it is final that can still change.' } : { word: 'Taken, not final', says: never }
    case 'final': return { word: 'Final', says: 'It was taken, and the log has made that final.' }
    case 'refused': return outcome.final ? { word: 'Refused', says: 'It has no effect, and that is final.' } : { word: 'Refused, not final', says: outcome.ends ? 'It has no effect. Until that is final it can still change.' : `It has no effect. ${never}` }
    case 'undetermined': return { word: 'Unknown', says: 'The log went on before those who sign for it decided this, so it may count or not.' }
    case 'not': return { word: 'Not sent', says: 'It came to no entry in the log.' }
    case 'elsewhere': return { word: 'Answered', says: outcome.why === null ? 'It was done, as far as this page was told. It can\u2019t follow it in a log, so it can\u2019t say whether that is final.' : 'This page can\u2019t follow it in a log. This came back:' }
    case 'unknown': return { word: 'Unknown', says: 'The page was closed before there was an answer, and this device has no entry of it. It may not have been sent.' }
  }
}

const time = (ms: number): string => new Date(ms).toISOString()
/** All lines of it further in, so that no text of somebody's can look like a line of the receipt itself. */
const within = (text: string): string => text.split(/\r\n|[\n\v\f\r\u0085\u2028\u2029]/u).map(line => `    ${line}`).join('\n')
/** One of them as plain text, to copy or save. `now`: as of when it is said. */
export function receipt({ log, by }: Pick<SentPage, 'log' | 'by'>, { at, sentence, outcome, why }: SentEntry, now: number): string {
  const { word, says } = outcomeWords(outcome), { lang, title, fields, confirm } = sentence
  return `${[
    `What became of it, as of ${time(now)}: ${word}. ${says}`, ...why === null ? [] : [within(why.text)],
    `Sent: ${time(at)}, by the clock of the device`,
    ...'fact' in outcome ? [`Entry: ${outcome.fact}`, ...outcome.dated === null ? [] : [`Dated in the log: ${time(outcome.dated)}`], ...outcome.before.map(id => `Written before as: ${id}`)] : ['Entry: none that is known here'],
    `Log: ${log}`, `By the key: ${by}`,
    `The words that stood there (${lang}):`, within(title), ...fields.flatMap(({ label, value }) => [within(`${label}:`), within(value).replace(/^/gmu, '    ')]), ...confirm === null ? [] : ['Pressed:', within(confirm)],
    'This device wrote this down for its person. It is no proof for others: they can look for the entry in the log.',
  ].join('\n')}\n`
}
