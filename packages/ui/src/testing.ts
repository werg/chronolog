/**
 * An app in a test without a browser: over the same two sides and the same messages as in a page (`workers.ts`), with a tab that reads just what they put on the screen. What a browser
 * makes of it is for the tests in `packages/ui/test`.
 */
import { MessageChannel } from 'node:worker_threads'
import type { AppModule, Event, Inside, Node, Read, SentenceField } from './app.js'
import type { Reading } from './guard.js'
import { serveView, type PortLike } from './app-side.js'
import { GuardWorkerController, type Did, type GuardFrame, type GuardStepResult } from './workers.js'

export type Places = ReadonlyMap<string, Node>
/** `at`: where it is. The names that the app gave to what is around it are in that (`View.named`). */
export type Which = (node: Node, texts: readonly string[], at: string) => boolean

const under = (xs: readonly Inside[]): string[] => xs.flatMap(x => (typeof x === 'string' ? [x] : 'slot' in x ? under(x.inside) : []))
/** What can be read on an element. The renderer puts the owner's words on what sends, and why nobody can beside it. */
export function textsOf(places: Places, at: string): string[] {
  const node = places.get(at)
  if (!node) return []
  const { sending } = node, lies = (xs: readonly Inside[]): string[] => xs.flatMap(x => (typeof x === 'string' ? [...textsOf(places, x), places.get(x)?.why?.text ?? ''] : 'text' in x ? [x.text] : lies(x.inside)))
  if (sending && sending.kind !== 'sheet' && node.on.some(([name, how]) => how === 'sendHere' && name === 'onClick')) return [sending.kind === 'form' ? sending.sentence.confirm ?? sending.sentence.title : sending.sentence.title]
  return [...node.is.says.map(([, text]) => text), ...lies(node.inside)].filter(text => text !== '')
}
export function find(places: Places, el: string, which: Which = () => true): string {
  const at = [...places].find(([p, n]) => n.el === el && which(n, textsOf(places, p), p))?.[0]
  if (at === undefined) throw new Error(`There is no such ${el} among ${[...new Set([...places.values()].map(n => n.el))].join(', ')}`)
  return at
}
export const labelled = (label: string): Which => n => n.is.says.some(([name, text]) => name === 'label' && text === label)

const nameOf = (n: Node): string => n.is.says.find(([name]) => name === 'label')?.[1] ?? (n.is.looks.find(([name]) => name === 'aria-label')?.[1][1] as string | undefined) ?? ''
/** What a tab in which nothing is wrong says of a gesture. */
export function readOf(places: Places, at: string, event: Event): Read {
  const by = (what: 'value' | 'place', key: string): string => [...places].find(([, n]) => n.is[what] === key)?.[0] ?? '', node = places.get(at)!
  if (event[0] === 'moves') return ['drag', textsOf(places, by('value', event[1])), places.get(by('place', event[2]))?.is.says.map(([, text]) => text) ?? []]
  if (event[0] === 'picks') return ['control', nameOf(node), textsOf(places, by('value', event[1])).join(' ')]
  if (event[0] === 'tells') return ['control', nameOf(node), event[1][0] === 'flag' ? (event[1][1] ? 'on' : 'off') : String(event[1][1])]
  if (node.sending?.kind !== 'form') return ['place', textsOf(places, at)]
  const all = (p: string): string[] => [p, ...under(places.get(p)!.inside).flatMap(all)], form = [...places].filter(([p, n]) => n.is.modal && all(p).includes(at)).at(-1)?.[0]
  const parts = form === undefined ? [...places.keys()] : all(form)
  const controls = parts.flatMap((p): SentenceField[] => { const n = places.get(p)!; return n.on.some(([, how]) => how === 'tells' || how === 'sendTells') ? [{ label: nameOf(n), value: n.is.says.find(([name]) => name === 'value')?.[1] ?? '' }] : [] })
  const { confirm, title } = node.sending.sentence
  return ['form', [confirm ?? title], controls, form === undefined ? parts.flatMap(p => textsOf(places, p)) : textsOf(places, form)]
}

export class Trial {
  frame: GuardFrame
  press = 0
  readonly #ports: { close(): void }[]
  private constructor(readonly guard: GuardWorkerController, first: GuardFrame, ports: { close(): void }[]) { this.frame = first; this.#ports = ports }
  static async of(lean: AppModule, known: Reading, twin: AppModule | null = null): Promise<Trial> {
    const { port1, port2 } = new MessageChannel(), guard = new GuardWorkerController({ lean, twin }, port1 as unknown as PortLike)
    serveView(lean, port2 as unknown as PortLike)
    return new Trial(guard, await guard.told(known), [port1, port2])
  }
  get places(): Places { return this.frame.places }
  /** What a tab would send of a gesture now. */
  gesture(el: string, name: string, event: Event, which?: Which): Did {
    const at = find(this.places, el, which)
    return { at, name, event, drawn: this.frame.drawn, press: ++this.press, read: readOf(this.places, at, event) }
  }
  async say(did: Did): Promise<GuardStepResult> { const is = await this.guard.did('tab', did); if (is) this.frame = is.frame; return is }
  did(el: string, name: string, event: Event, which?: Which): Promise<GuardStepResult> { return this.say(this.gesture(el, name, event, which)) }
  click(text: string): Promise<GuardStepResult> { return this.did('Button', 'onClick', ['here'], (_, texts) => texts.includes(text)) }
  type(label: string, text: string): Promise<GuardStepResult> { return this.did('TextField', 'onChange', ['tells', ['text', text]], labelled(label)) }
  async told(known: Reading): Promise<void> { this.frame = await this.guard.told(known) }
  close(): void { for (const port of this.#ports) port.close() }
}
