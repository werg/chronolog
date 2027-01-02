/// <reference lib="dom" />
/**
 * What somebody sent from this device and what became of it: the last one in a line below the app, and all of them in a fold, each as a receipt to copy or save. It is the page's and no app's. All of it
 * comes from the Guard's Worker (`sent.ts`), which an app has no way to. What an app says by itself of something that was sent is only its word.
 */
import { createElement, useId, useState, useSyncExternalStore, type ReactNode, type SyntheticEvent } from 'react'
import type { ToldOfSent } from '../device.js'
import { outcomeWords, receipt, type SentEntry, type SentPage } from '../sent.js'

/** How many more are shown at a time. */
const MORE = 20
/** Longer words than this scroll in a box of their own. */
const LONG = 800

/** What the tab knows of it. */
export class SentList {
  #page: SentPage | null = null
  /** What was the last one as the page was opened. Only of later ones the line speaks. */
  #before: string | null | undefined
  readonly #hear = new Set<() => void>()
  constructor(private readonly call: (most: number) => Promise<unknown>) {}

  on = (tell: () => void): (() => void) => { this.#hear.add(tell); return () => { this.#hear.delete(tell) } }
  page = (): SentPage | null => this.#page
  /** The last one that was sent since the page was opened. */
  latest = (): SentEntry | null => { const is = this.#page?.entries[0]; return is && is.id !== this.#before ? is : null }
  async ask(most: number): Promise<void> { this.take(await this.call(most) as SentPage | null) }
  take(page: SentPage | ToldOfSent | null): void {
    if (page === null || (this.#page !== null && page.turn < this.#page.turn)) return
    this.#before ??= page.entries[0]?.id ?? ''
    this.#page = page
    for (const tell of this.#hear) tell()
  }
}

function Entry({ page, entry, tell }: { readonly page: SentPage; readonly entry: SentEntry; readonly tell: (says: string) => void }): ReactNode {
  const { sentence: { title, fields, confirm, lang }, at, outcome, why } = entry, { word, says } = outcomeWords(outcome), named = useId(), fact = 'fact' in outcome ? outcome.fact : null
  const long = fields.reduce((n, f) => n + f.label.length + f.value.length, 0) > LONG, text = () => receipt(page, entry, Date.now())
  // Without a promise where a page may not write there, as on an address that isn't secure
  const copy = () => { void (async () => { try { await navigator.clipboard.writeText(text()); tell('Copied.') } catch { tell('This browser lets nothing be copied here. You can save it.') } })() }
  const save = () => {
    const url = URL.createObjectURL(new Blob([text()], { type: 'text/plain;charset=utf-8' }))
    Object.assign(document.createElement('a'), { href: url, download: `receipt-${(fact ?? entry.id).slice(0, 12)}.txt` }).click()
    setTimeout(() => { URL.revokeObjectURL(url) }, 60_000)
  }
  return createElement('li', null,
    createElement('div', { lang, className: 'ui-sent-words', ...long ? { role: 'group', tabIndex: 0, 'aria-labelledby': named } : {} },
      createElement('strong', { id: named }, title),
      fields.length > 0 && createElement('dl', null, ...fields.flatMap((f, i) => [createElement('dt', { key: `dt-${i}` }, f.label), createElement('dd', { key: `dd-${i}` }, f.value)])),
      confirm !== null && createElement('p', null, createElement('span', { lang: 'en' }, 'Pressed: '), confirm)),
    createElement('p', null, createElement('b', null, `${word}.`), ` ${says}`, why !== null && [' ', createElement('q', { key: 'why', lang: why.lang }, why.text)]),
    createElement('p', null, 'Sent ', createElement('time', { dateTime: new Date(at).toISOString() }, new Date(at).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'medium' })), fact !== null && [', entry ', createElement('code', { key: 'fact' }, fact)]),
    createElement('button', { type: 'button', 'aria-describedby': named, onClick: copy }, 'Copy receipt'), ' ', createElement('button', { type: 'button', 'aria-describedby': named, onClick: save }, 'Save receipt'))
}

export function Sent({ list }: { readonly list: SentList }): ReactNode {
  const page = useSyncExternalStore(list.on, list.page), latest = useSyncExternalStore(list.on, list.latest), [most, setMost] = useState(0), [says, setSays] = useState('')
  const show = (many: number) => { setMost(many); setSays(''); list.ask(Math.max(1, many)).catch((error: unknown) => { setSays(`This can\u2019t be shown: ${error instanceof Error ? error.message : String(error)}`) }) }
  return createElement('div', { className: 'ui-sent', lang: 'en' },
    // It is there from the start, so that screen readers hear what comes into it
    createElement('p', { role: 'status', className: 'ui-sent-last' }, latest !== null && [createElement('q', { key: 'what', lang: latest.sentence.lang }, latest.sentence.title), ` ${outcomeWords(latest.outcome).word}. `, latest.why !== null && createElement('span', { key: 'why', lang: latest.why.lang }, latest.why.text)]),
    page !== null && page.entries.length > 0 && createElement('details', { onToggle: (e: SyntheticEvent<HTMLDetailsElement>) => { const { open } = e.currentTarget; if (open !== most > 0) show(open ? MORE : 0) } }, createElement('summary', null, 'What you sent from this device'),
      most > 0 && [
        createElement('p', { key: 'about' }, page.lasting ? 'The newest first, in the words that stood there. This device keeps them, and asks the log each time what became of them.' : 'The newest first, in the words that stood there. This browser lets the page keep nothing, so they are gone once it is closed, and older ones may be missing.'),
        createElement('ol', { key: 'all' }, ...page.entries.map(entry => createElement(Entry, { key: entry.id, page, entry, tell: setSays }))),
        page.more && createElement('button', { key: 'more', type: 'button', onClick: () => { show(most + MORE) } }, 'Show older ones'),
      ]),
    createElement('p', { role: 'status' }, says))
}
