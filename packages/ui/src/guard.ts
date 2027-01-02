/**
 * The Guard: it is beside the key, and nothing is signed or written that it didn't let out. It holds for every app, whatever its author did.
 *
 * A command goes out if the owner has a sentence for it now and had the same one as it was drawn (`means`), all of that sentence and nothing else was read where somebody acted
 * (`Ui.Sentence.unread`), and no other command went out for that press. What the owner has a sheet for waits until somebody confirms the sheet.
 *
 * The sentence and what is unread of it are computed by the owner's Lean, as the proofs say (`Guard.always_means`, `Guard.always_read`). `guard.wasm`, which is proved by itself, puts the answers together.
 */
import { AS_SHEET, REFUSAL, SAFE, UNREAD, type AppModule, type PlaceKind, type Read, type Reason, type Sentence } from './app.js'
import { defaultProvedGuardWasm, sentenceDigest, type ProvedGuardWasm } from './guard-wasm.js'
import type { Data, Value } from './translate.js'

/** What there is for whoever is at this device (`Ui.Known`). In which language they read of it isn't for a log to say. */
export interface Known { readonly state: Data; readonly me: string }
/** The same as somebody reads it. `lang`: one of `CommandGuard.langs`. Sentences are made from this alone, so what was drawn in one language sends nothing once it is another. */
export interface Reading extends Known { readonly lang: string }
/**
 * The language for somebody who reads these, best first: the first of them that the owner has words in, also where the two differ in the region alone. Who reads none of them gets the owner's first.
 */
export function langFor(langs: readonly string[], reads: readonly string[]): string {
  for (const asked of reads) {
    const want = asked.toLowerCase()
    for (let tag = want; tag !== ''; tag = tag.slice(0, Math.max(0, tag.lastIndexOf('-')))) { const is = langs.find(l => l.toLowerCase() === tag); if (is !== undefined) return is }
    const near = want === '' ? undefined : langs.find(l => l.toLowerCase().startsWith(`${want}-`))
    if (near !== undefined) return near
  }
  return langs[0] ?? 'und'
}
/** What the key signs for a command (`Ui.Signed`). `once`: 32 bytes that no other one has. */
export type Sign = (once: Uint8Array) => Uint8Array | null
export interface PendingSheet { readonly id: string; readonly sentence: Sentence }

/**
 * `barred`: the owner lets nobody send that now. `changed`: it isn't what it was as it was drawn. `used`: something went out for this press already.
 * `kind`: the owner asks for it in another way than the app does. `unread`: that couldn't be read there, or it stood there and isn't sent.
 */
export type Refusal = { readonly reason: 'barred' | 'changed' | 'used' | 'kind' } | { readonly reason: 'unread'; readonly unread: readonly string[] }
export type Decision = { readonly go: 'send'; readonly command: Data; readonly sign: Sign; /** The words that were read, as the owner has them. */ readonly sentence: Sentence } | { readonly go: 'sheet'; readonly sheet: PendingSheet } | { readonly go: 'no'; readonly why: Refusal }

/** Which press of somebody's hand it was, in which tab and where. Presses are counted up. */
export interface Press { readonly tab: string; readonly press: number; readonly at: string }

/** Compare two plain values structurally. */
export const sameData = (a: unknown, b: unknown): boolean => {
  if (a === b) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null || Array.isArray(a) !== Array.isArray(b)) return false
  const x = Object.keys(a), y = Object.keys(b)
  return x.length === y.length && x.every(k => Object.hasOwn(b, k) && sameData((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]))
}

interface Waiting { readonly tab: string; readonly command: Data; readonly sentence: Sentence }
const TABS = 64
/** A sentence as Lean has it: the language stands beside it. */
const bare = ({ kind, title, fields, confirm }: Sentence): Omit<Sentence, 'lang'> => ({ kind, title, fields, confirm })
const no = (why: Refusal): Decision => ({ go: 'no', why })
/** What the owner says of an app's commands, whatever kind of rules they are (`Ui.World`). */
const worldOf = ({ call, read, roots, rulesName, kind }: AppModule): Value => (kind === 'Ui.Together' ? call(roots['Ui.Together.toWorld'], roots[rulesName]) : read(kind, roots[rulesName])[1]!)

export class CommandGuard {
  /** The languages that the owner has words in. The first is for whoever reads none of them. */
  readonly langs: readonly string[]
  readonly #world: Value
  readonly #twinWorld: Value
  readonly #bytes: Value
  readonly #twinBytes: Value
  /** What each tab's last press sent, and where. */
  readonly #last = new Map<string, { readonly press: number; readonly at: string; readonly kind: PlaceKind }>()
  readonly #sheets = new Map<string, Waiting>()
  readonly #states = new WeakMap<Known, Value>()
  readonly #twinStates = new WeakMap<Known, Value>()
  #sheet = 0

  /**
   * `twin`: the same app without the shortcuts of `QUICK` (`makeApp(…, { quick: false })`). With it, each sentence and each signed byte is worked out a second time, and nothing goes out
   * where the two differ. So a shortcut that is wrong can stop a command, but can't say or sign another.
   */
  constructor(
    private readonly lean: AppModule,
    private readonly twin: AppModule | null = null,
    private readonly wasm: ProvedGuardWasm = defaultProvedGuardWasm(),
  ) {
    const { read, roots, rulesName, kind } = lean, rules = roots[rulesName], both = kind === 'Ui.Together'
    this.#world = worldOf(lean)
    this.langs = [...new Set(lean.out('texts', read('Ui.World', this.#world)[5]) as readonly string[])]
    this.#bytes = kind === 'Ui.Rules' ? null : read('Ui.Signed', both ? read(kind, rules)[1] : rules)[2]!
    if (twin) {
      const pr = twin.roots[twin.rulesName], pb = twin.kind === 'Ui.Together'
      this.#twinWorld = worldOf(twin)
      this.#twinBytes = twin.kind === 'Ui.Rules' ? null : twin.read('Ui.Signed', pb ? twin.read(twin.kind, pr)[1] : pr)[2]!
    } else {
      this.#twinWorld = null
      this.#twinBytes = null
    }
  }

  #state(known: Known): Value {
    let state = this.#states.get(known)
    if (state === undefined) this.#states.set(known, state = this.lean.into('state', known.state))
    return state
  }

  #twinState(known: Known): Value {
    let state = this.#twinStates.get(known)
    if (state === undefined) this.#twinStates.set(known, state = this.twin!.into('state', known.state))
    return state
  }

  /** What the owner's Lean gives for a command and whoever reads of it, by both modules. Null where the two differ, and for what is no command. */
  #asked<T>(known: Reading, command: Data, ask: (by: AppModule, world: Value, state: Value, me: Value, command: Value) => T | null): T | null {
    const by = (lean: AppModule, world: Value, state: () => Value): T | null => {
      try { return ask(lean, world, state(), lean.make('Ui.Reader', 'mk', known.me, known.lang), lean.into('command', command)) } catch (error) {
        if ((error as { code?: unknown }).code === 'NOT_OF_ITS_FORM') return null
        throw error
      }
    }
    const is = by(this.lean, this.#world, () => this.#state(known))
    return is === null || !this.twin || sameData(by(this.twin, this.#twinWorld, () => this.#twinState(known)), is) ? is : null
  }

  /** What the owner says of a command in this state, in the language that it is read in. Null if nobody can send it, or if there is something in it that nobody would see. */
  means(known: Reading, command: Data): Sentence | null {
    return this.#asked(known, command, ({ call, read, out, now, roots }, world, state, me, what) => {
      const [, , , means, , , lang] = read('Ui.World', world), [is, said] = read('Option', call(means, state, me, what))
      return is === 'some' && out('yes', call(roots[SAFE], said)) === true ? { ...out('sentence', said) as unknown as Omit<Sentence, 'lang'>, lang: now(call(lang, me, what)) as string } : null
    })
  }

  /**
   * Why the owner lets nobody send that in this state, to stand beside its place. Null if it can be sent, or if the owner says nothing of it. No decision rests on this: it is only shown.
   * It is worked out twice like a sentence, and nothing is said where the two differ.
   */
  why(known: Reading, command: Data): Reason | null {
    return this.#asked(known, command, ({ call, read, out, now, roots }, world, state, me, what) => {
      const [is, said] = read('Option', call(roots[REFUSAL], world, state, me, what))
      return is === 'some' ? { text: out('text', said) as string, lang: now(call(read('Ui.World', world)[6], me, what)) as string } : null
    })
  }

  /** What the log said no with, in the language of whoever reads it: if the owner's `why` has just that for this command in one of the owner's languages. Null if it hasn't, and then the log's own words stand. */
  inWords(known: Reading, command: Data, said: string): Reason | null {
    return this.langs.some(lang => this.why({ ...known, lang }, command)?.text === said) ? this.why(known, command) : null
  }

  /** What keeps the command here: what wasn't read of its sentence, or is there beside it. */
  #unread(sentence: Sentence, seen: Read | null): readonly string[] {
    const { call, into, out, roots } = this.lean
    try { return out('texts', call(roots[UNREAD], into('sentence', bare(sentence)), into('read', seen))) as readonly string[] } catch (error) {
      if ((error as { code?: unknown }).code === 'NOT_OF_ITS_FORM') return [sentence.title]
      throw error
    }
  }

  #sign(known: Known, command: Data): Sign {
    return once => {
      if (this.#bytes === null) return null
      const { call, read, into, bytesOf, kind } = this.lean
      let state = this.#state(known), what = into('command', command)
      if (kind === 'Ui.Together') {
        // Only what goes to the ledger is signed
        const [to, it] = read('Ui.One', what)
        if (to !== 'ledger') return null
        what = it!; state = read('Ui.Each', state)[1]!
      }
      const [is, made] = read('Option', call(this.#bytes, state, what, once))
      const primary = is === 'some' ? bytesOf(made) : null
      if (this.twin && this.#twinBytes !== null) {
        const p = this.twin
        let pState = this.#twinState(known), pWhat = p.into('command', command)
        if (p.kind === 'Ui.Together') {
          const [to, it] = p.read('Ui.One', pWhat)
          if (to !== 'ledger') return null
          pWhat = it!; pState = p.read('Ui.Each', pState)[1]!
        }
        const [pis, pmade] = p.read('Option', p.call(this.#twinBytes, pState, pWhat, once))
        const check = pis === 'some' ? p.bytesOf(pmade) : null
        if (primary === null || check === null || primary.length !== check.length) return null
        for (let i = 0; i < primary.length; i++) if (primary[i] !== check[i]) return null
      }
      return primary
    }
  }

  /** A press sends once. Only a control that is moved while it is held down, such as a slider, sends each of its values. */
  #fresh({ tab, press, at }: Press, kind: PlaceKind): boolean {
    const last = this.#last.get(tab)
    return Number.isSafeInteger(press) && (!last || press > last.press || (press === last.press && kind === 'input' && last.kind === 'input' && last.at === at))
  }
  #use({ tab, press, at }: Press, kind: PlaceKind): void {
    this.#last.delete(tab); this.#last.set(tab, { press, at, kind })
    for (const old of [...this.#last.keys()].slice(0, -TABS)) this.#last.delete(old)
  }

  /** `then`: what was known as it was drawn. `stood`: the sentence that the renderer put there, where it did. `seen`: what the tab read there. */
  check({ by, now, then, stood, kind, command, seen }: { readonly by: Press; readonly now: Reading; readonly then: Reading; readonly stood?: Sentence | undefined; readonly kind: PlaceKind; readonly command: Data; readonly seen: Read | null }): Decision {
    const is = this.means(now, command), was = now === then ? is : this.means(then, command)
    // A sheet of the Guard's own shows more than any place does, so the owner may ask for one wherever the app has the command
    const asked = is?.kind === 'sheet' ? 'sheet' : kind, fresh = this.#fresh(by, asked), unread = is && asked !== 'sheet' ? this.#unread(is, seen) : []
    const verdict = this.wasm.decide({
      currentMeansDigest: sentenceDigest(is), seenMeansDigest: sentenceDigest(was), renderedMeansDigest: sentenceDigest(stood ?? is),
      allowed: is !== null, expectedKind: is?.kind ?? kind, actualKind: asked, unreadCount: unread.length, gestureFresh: fresh,
    })
    if (is && verdict !== 'deny') {
      this.#use(by, asked)
      return verdict === 'sheet' ? { go: 'sheet', sheet: this.#ask(by.tab, command, is) } : { go: 'send', command, sign: this.#sign(now, command), sentence: is }
    }
    if (!fresh) return no({ reason: 'used' })
    if (!is) return no({ reason: was ? 'changed' : 'barred' })
    if (is.kind !== asked) return no({ reason: 'kind' })
    return unread.length > 0 && sameData(is, was) ? no({ reason: 'unread', unread }) : no({ reason: 'changed' })
  }

  #ask(tab: string, command: Data, sentence: Sentence): PendingSheet {
    const id = `sheet-${++this.#sheet}`
    // A tab shows one at a time
    for (const [old, it] of this.#sheets) if (it.tab === tab) this.#sheets.delete(old)
    this.#sheets.set(id, { tab, command, sentence })
    return { id, sentence }
  }

  #asSheet(sentence: Sentence): Sentence { const { call, into, out, roots } = this.lean; return { ...out('sentence', call(roots[AS_SHEET], into('sentence', bare(sentence)))) as unknown as Omit<Sentence, 'lang'>, lang: sentence.lang } }

  /** A command that no place of the app stands for, such as one that other code on the page asks for: a sheet says what it is, and nothing goes out without it. */
  propose(tab: string, now: Reading, command: Data): PendingSheet | null {
    const is = this.means(now, command)
    return is ? this.#ask(tab, command, this.#asSheet(is)) : null
  }

  /** The button of a sheet was pressed. If something couldn't be read, the sheet stays for another try. */
  confirm({ by, id, now, seen }: { readonly by: Press; readonly id: string; readonly now: Reading; readonly seen: Read | null }): Decision {
    const it = this.#sheets.get(id)
    if (!it || it.tab !== by.tab) return no({ reason: 'barred' })
    const said = this.means(now, it.command), is = said && this.#asSheet(said), fresh = this.#fresh(by, 'sheet'), unread = this.#unread(it.sentence, seen)
    const verdict = this.wasm.decide({
      currentMeansDigest: sentenceDigest(is), seenMeansDigest: sentenceDigest(it.sentence), renderedMeansDigest: sentenceDigest(it.sentence),
      // For `guard.wasm` the button of a sheet is one that acts
      allowed: is !== null, expectedKind: 'action', actualKind: 'action', unreadCount: unread.length, gestureFresh: fresh,
    })
    if (is && verdict === 'permit') {
      this.#use(by, 'sheet'); this.#sheets.delete(id)
      return { go: 'send', command: it.command, sign: this.#sign(now, it.command), sentence: is }
    }
    if (!fresh) return no({ reason: 'used' })
    if (is && sameData(is, it.sentence)) return no({ reason: 'unread', unread })
    this.#sheets.delete(id)
    return no({ reason: 'changed' })
  }

  cancel(tab: string, id: string): void { if (this.#sheets.get(id)?.tab === tab) this.#sheets.delete(id) }
}
