/**
 * What is made of an app in Lean (`Ui.App`) and its rules (`Ui.Rules`, `Ui.Signed`, or `Ui.Together` for an app over a ledger, a topic and the owner's acts):
 * - `device`: ES module (`AppModule`) for the App Worker (`app`, `COMES`, `STATIC_SEND`)
 * - `guard`: ES module (`GuardModule`) for the separate Guard Worker (`rules` / `means` / `signed`)
 * - `reducer`: topic reducer for `Ui.Rules` and for the topic of `Ui.Together` (null for `Ui.Signed`)
 */
import { constantOf, translate, typeOf, type Forms, type Lean, type Term } from './translate.js'

/** `Ui.Val` as plain data. */
export type Val = readonly ['flag', boolean] | readonly ['num', n: number | string, places: number | string] | readonly ['text', string] | readonly ['list', readonly Val[]] | readonly ['fields', readonly (readonly [name: string, is: Val])[]]
/** `Ui.PlaceKind` as plain data (the four sending places). */
export type PlaceKind = 'action' | 'input' | 'form' | 'sheet'
/** `Ui.Field` as plain data. */
export interface SentenceField { readonly label: string; readonly value: string }
/** `Ui.Sentence` as plain data, with its language. `lang` is the Guard's (`Ui.World.lang`): a sentence in Lean can't say it of itself. */
export interface Sentence {
  readonly kind: PlaceKind
  readonly title: string
  readonly fields: readonly SentenceField[]
  readonly confirm: string | null
  readonly lang: string
}
/** Why nobody can send something, in the owner's words, and the language of those. */
export interface Reason { readonly text: string; readonly lang: string }
/** `Ui.Is` as plain data: what an element is given. */
export interface Is {
  readonly says: readonly (readonly [name: string, text: string])[]
  readonly looks: readonly (readonly [name: string, is: Val])[]
  readonly value: string | null
  readonly place: string | null
  readonly off: boolean
  readonly shut: boolean
  readonly modal: boolean
  readonly cas: string | null
  readonly link: string | null
}
/** What lies in an element: one that has a place of its own, a text, or what goes to one of the element's slots. */
export type Inside = string | { readonly text: string } | { readonly slot: string; readonly inside: readonly Inside[] }
export type HandlerKind = 'here' | 'tells' | 'picks' | 'moves' | 'sendHere' | 'sendTells' | 'sendPicks' | 'sendMoves'
/** One element on the screen, as a tab gets it. If `sending` is present, the renderer fills the sending place directly from `sending.sentence`. */
export interface Node {
  readonly el: string
  readonly is: Is
  readonly on: readonly (readonly [name: string, how: HandlerKind, kind?: PlaceKind])[]
  readonly inside: readonly Inside[]
  /** From the Guard, for an element that sends one command (`sendHere`): what the owner says of it. Null: the owner lets nobody send that now. */
  readonly sending?: { readonly kind: PlaceKind; readonly sentence: Sentence } | null
  /** From the Guard, only where the owner lets nobody send: why, in the owner's words (`Ui.World.refusal`). It stands beside what would be pressed. */
  readonly why?: Reason
}
/** `Ui.Read` as plain data: what stood where somebody acted. */
export type Read = readonly ['place', words: readonly string[]] | readonly ['control', name: string, value: string]
  | readonly ['form', button: readonly string[], controls: readonly SentenceField[], around: readonly string[]]
  | readonly ['drag', what: readonly string[], onto: readonly string[]] | readonly ['sheet', words: readonly string[]]
/** `Ui.Event` as plain data: what a tab says of a gesture. */
export type Event = readonly ['here'] | readonly ['tells', Val] | readonly ['picks', string] | readonly ['moves', what: string, onto: string]

export type RulesKind = 'Ui.Rules' | 'Ui.Signed' | 'Ui.Together'
export interface AppMade {
  readonly kind: RulesKind
  /** An ES module (`AppModule`) for the App Worker & Guard Worker. */
  readonly device: string
  /** The source of the reducer, whole. Null for an app over a program of another kind (`Ui.Signed`). */
  readonly reducer: string | null
  readonly forms: Forms
}

const TYPES = ['Ui.App', 'Ui.World', 'Ui.Rules', 'Ui.Signed', 'Ui.Together', 'Ui.Each', 'Ui.One', 'Ui.Known', 'Ui.Reader', 'Ui.View', 'Ui.On', 'Ui.Outcome', 'Ui.PlaceKind', 'Ui.Sentence', 'Ui.Field', 'Ui.Tx', 'Option', 'Prod', 'Except']
/** What says of a gesture whether it counts, and what comes of it (`Ui.View.comes`). */
export const COMES = 'Ui.View.comes'
/** Extracts a static `sendHere` command from a view element so the Guard can pre-render `means`. */
export const STATIC_SEND = 'Ui.View.staticSend'
/** What the Guard asks of a sentence: what of it wasn't read, whether it is safe to show, and what it is as a sheet. */
export const UNREAD = 'Ui.Sentence.unread', SAFE = 'Ui.Sentence.safe', AS_SHEET = 'Ui.Sentence.asSheet'
/** What the Guard asks of the owner where nothing can be sent: why not. */
export const REFUSAL = 'Ui.World.refusal'
const ASKED = [COMES, STATIC_SEND, UNREAD, SAFE, AS_SHEET, REFUSAL]
/** By what names an app is known in Lean: those of its module. A log fixes `rules` (including `means`) and `promise` (history law), and a release has `app` and `keeps`. */
export const namesOf = (module: string) => ({ app: `${module}.app`, rules: `${module}.rules`, promise: `${module}.promise`, keeps: `${module}.keeps` })
/** What of it a program has to hold (`lean-program`), the app first. */
export const programOf = (module: string): readonly string[] => {
  const { app, rules } = namesOf(module)
  return [app, rules, ...ASKED, ...TYPES, 'Ui.Is', 'Ui.Read', 'Ui.Event', 'Ui.App.Happens', 'Ui.World.State', 'Ui.World.Command', 'Ui.World.means', 'Ui.Rules.toWorld', 'Ui.Signed.toWorld', 'Ui.Together.toWorld', 'Ui.Together.topic']
}

/** `text`: what `lean-program` gave for the app of this module. `quick`: see `translate`. */
export function makeApp(text: string, module: string, { quick = true }: { readonly quick?: boolean } = {}): AppMade {
  const { app, rules } = namesOf(module), kind = typeOf(text, rules)
  if (kind !== 'Ui.Rules' && kind !== 'Ui.Signed' && kind !== 'Ui.Together') throw new Error(`${rules} is neither Ui.Rules nor Ui.Signed nor Ui.Together`)
  const world: Term = [`${kind}.toWorld`, rules], formsOf = (world: Term): Record<string, Term> => ({ state: ['Ui.World.State', world], command: ['Ui.World.Command', world] }), forms = formsOf(world)
  // The log runs the topic's rules, and nothing of what goes elsewhere
  const topic = kind === 'Ui.Signed' ? null : kind === 'Ui.Rules' ? rules : constantOf(text, ['Ui.Together.topic', rules])
  const { code, forms: all } = translate(text, {
    roots: [app, rules, 'Ui.Together.toWorld', ...ASKED], types: TYPES,
    forms: { ...forms, happens: ['Ui.App.Happens', world, app], is: 'Ui.Is', event: 'Ui.Event', sentence: 'Ui.Sentence', placeKind: 'Ui.PlaceKind', read: 'Ui.Read', texts: ['List', 'String'], text: 'String', yes: 'Bool' },
  }, { quick })
  const missing = [...new Set([...code.matchAll(/new Error\("([^"]+) can't be computed"\)/gu)].map(m => m[1]))]
  if (missing.length > 0) throw new Error(`What the app does rests on what can't be computed: ${missing.join(', ')}. Some of Lean's own functions do, such as String.toNat?`)
  return {
    device: `${code}export const app = ${JSON.stringify(app)}, rulesName = ${JSON.stringify(rules)}, kind = ${JSON.stringify(kind)};\n`, forms: all, kind,
    reducer: topic === null ? null : reducerOf(translate(text, { roots: [topic], types: ['Ui.Rules', 'Ui.World', 'Ui.Tx', 'Except'], forms: formsOf(['Ui.Rules.toWorld', topic]) }, { quick }).code, topic),
  }
}
/** The module of an app and its owner rules/means, as the App Worker and Guard Worker have it. */
export type AppModule = Lean & {
  readonly app: string
  readonly rulesName: string
  readonly kind: RulesKind
}

const reducerOf = (code: string, rules: string) => `${code.replace(/^export /gmu, '')}
const [, , start, apply] = read('Ui.Rules', roots[${JSON.stringify(rules)}]);
export default {
  reduce(state, tx) {
    let command;
    try { command = into('command', tx.payload); } catch { return { ok: false, code: 'app:not_a_command' }; }
    const [is, x] = read('Except', call(apply, state === null ? start : into('state', state), make('Ui.Tx', 'mk', tx.author, tx.account ?? tx.author, tx.opId, BigInt(tx.authorTimestampMs)), command));
    return is === 'ok' ? { ok: true, state: out('state', x) } : { ok: false, code: 'app:refused', detail: now(x) };
  },
  query(state) { return state === null ? out('state', start) : state; },
};
`
