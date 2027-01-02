/**
 * The approval window (docs/APPROVALS.md): a page on an origin of its own that shows somebody what is asked of them, asks for their
 * passkey, and signs just that. Its key comes out of the passkey for one signature and is gone after it. Nothing a page says is shown
 * as if the window knew it: what stands here was read from what is signed, or from bytes that it names by their hash.
 *
 * What it can show are the `ApprovalKind`s and `EntryReader`s it is started with, a file each. What none of them knows is never signed.
 */
import { APPROVAL_PROTOCOL, type ApprovalObject, type ApprovalRefusal, type FromWindow } from './approval.js'
import { drawShown, NotShown, type Shown } from './approval-view.js'
import { runWays, usePasskey, type WayReader, type WaysAnswer } from './approval-ways.js'
import { PasskeyError, type PasskeySecret } from './passkey.js'

export { NotShown }

/** Bytes by their hash, checked. Rejects with `NotShown` where the page has none or others. */
export type ObjectReader = (what: ApprovalObject) => Promise<Uint8Array>

export interface AskedFor {
  /** The page that asks, as the browser says. */
  readonly origin: string
  /** What it sent, of which nothing is known yet. */
  readonly of: unknown
  readonly object: ObjectReader
}

/** What somebody agreed to. */
export interface Agreed {
  readonly answer: unknown
  /** What the page may still send, `times` over: each is answered, and after the last nothing is left of the key. */
  readonly then?: { readonly times: number; readonly answer: (message: unknown) => unknown; readonly end: () => void }
}

export interface ApprovalKind {
  readonly kind: string
  /** What the person sees, and what their yes gives. */
  show(asked: AskedFor): Promise<{ readonly shown: Shown; readonly yes: (secret: PasskeySecret) => Promise<Agreed> }>
  /** Where it also changes whose keys count, with keys that only this window has: a second way in, and back in (`approval-ways.ts`). */
  readonly ways?: WayReader
}

export interface ApprovalWindowConfig {
  readonly root: HTMLElement
  readonly kinds: readonly ApprovalKind[]
  /** Checks what a page hands over. */
  readonly holds: (what: ApprovalObject, bytes: Uint8Array) => boolean
  /** For whom a passkey is made here: the window's host, and how password managers list it. */
  readonly passkey: { readonly rpId: string; readonly name: string }
}

/** The page has this long to send what it wants sealed: it is ready the moment it hears of the yes. */
const SEAL_MS = 30_000
/** Longer than a double click: somebody who clicked twice on the page didn't agree to what came up under it. */
const SETTLE_MS = 700
/** What a page asks for to have keys added, and not for one of the `kinds`: each of its parts is. */
const WAYS = 'ways'
const MAX_OBJECT_BYTES = 256 * 1024 * 1024

/** Run the window. */
export function startApprovalWindow({ root, kinds, holds, passkey }: ApprovalWindowConfig): void {
  const opener = window.opener as Window | null
  const say = (text: string) => {
    const line = Object.assign(document.createElement('p'), { textContent: text })
    line.setAttribute('role', 'status')
    root.replaceChildren(line)
  }
  // Its headers forbid a frame already. In one, a page could lay something over the button
  if (window.top !== window.self) { say('This window only works by itself.'); return }
  if (opener === null) { say('A page opens this window when it needs your approval. There is nothing to approve now.'); return }
  say('Waiting for the page that asks…')
  const greeted = (event: MessageEvent): void => {
    const [port] = event.ports
    if (event.source !== opener || port === undefined || (event.data as { approval?: unknown } | null)?.approval !== APPROVAL_PROTOCOL) return
    window.removeEventListener('message', greeted)
    void serve(event.origin, port)
  }
  window.addEventListener('message', greeted)
  opener.postMessage({ approval: APPROVAL_PROTOCOL }, '*')

  async function serve(origin: string, port: MessagePort): Promise<void> {
    const wanted = new Map<number, (bytes: unknown) => void>(), tell = (message: FromWindow) => { port.postMessage(message) }
    const no = (code: ApprovalRefusal, why: string) => { tell({ no: code, why }) }
    let wants = 0, first: { readonly id: number; readonly kind: string; readonly of: unknown } | undefined, more: ((id: number, message: unknown) => void) | undefined
    const object: ObjectReader = async what => {
      const n = wants++
      const bytes = await new Promise<unknown>(resolve => { wanted.set(n, resolve); tell({ want: n, object: what }) })
      if (!(bytes instanceof Uint8Array) || bytes.length > MAX_OBJECT_BYTES) throw new NotShown('The page doesn\'t have everything that has to be looked at. Try again there once it is up to date.')
      // Its own copy: a page that shares the memory could change it after the check
      const own = Uint8Array.from(bytes)
      if (!holds(what, own)) throw new NotShown('The page handed over something else than what is to be approved. Nothing was approved.')
      return own
    }
    port.onmessage = ({ data }: MessageEvent<unknown>) => {
      if (typeof data !== 'object' || data === null) return
      const { got, bytes, id, kind, of, then } = data as Record<string, unknown>
      if (typeof got === 'number') { wanted.get(got)?.(bytes); wanted.delete(got) }
      else if (typeof id !== 'number') return
      else if (first === undefined && typeof kind === 'string') { first = { id, kind, of }; void show(first) }
      else if (then !== undefined) more?.(id, then)
    }

    async function show({ id, kind: name, of }: NonNullable<typeof first>): Promise<void> {
      const kind = kinds.find(k => k.kind === name)
      try {
        if (!/^https?:\/\//u.test(origin)) throw new NotShown('The page that asks has no address of its own.')
        say('Reading what is asked…')
        if (name === WAYS) { await ways(id, of); return }
        if (kind === undefined) throw new NotShown('This window doesn\'t know what the page asks for.')
        const { shown, yes } = await kind.show({ origin, of, object })
        let agreed = false
        const view = drawShown(root, {
          origin, shown, settleMs: SETTLE_MS,
          async approve(make) {
            if (agreed) return
            const used = await usePasskey(passkey, make, text => { view.say(text) })
            if (used === null) return
            agreed = true
            const { answer, then } = await yes(used.secret)
            if (then !== undefined) await answerAll(then, () => { tell({ to: id, answer }) })
            else tell({ to: id, answer })
            view.done()
            window.close()
          },
          decline() { no('declined', 'Nobody approved it.'); window.close() },
          failed(error) {
            known(error)
            view.say(wordsOf(error)); if (agreed) { view.done(wordsOf(error)); no('failed', wordsOf(error)) }
          },
        })
      } catch (error) {
        known(error)
        say(wordsOf(error))
        no(error instanceof NotShown ? 'unknown' : 'failed', wordsOf(error))
      }
    }

    async function ways(id: number, of: unknown): Promise<void> {
      let early: WaysAnswer | null = null
      // What they came for is approved by then, and the rest is an offer: whoever closes the window has said no only to that
      const leaves = (): void => { if (early !== null) tell({ to: id, answer: early }) }
      window.addEventListener('pagehide', leaves)
      try {
        const answer = await runWays({ root, origin, of, object, kinds, passkey, settleMs: SETTLE_MS, begun(answer) { early = answer }, wordsOf(error) { known(error); return wordsOf(error) } })
        early = null
        if (answer === null) no('declined', 'Nobody approved it.')
        else tell({ to: id, answer })
        say(answer === null ? 'Nothing was approved. You can close this window.' : 'Approved. You can close this window.')
        window.close()
      } finally { window.removeEventListener('pagehide', leaves) }
    }

    function answerAll({ times, answer, end }: NonNullable<Agreed['then']>, begin: () => void): Promise<void> {
      return new Promise<void>((resolve, reject) => {
        let left = times
        const late = setTimeout(() => { reject(new NotShown('The page didn\'t go on. Not everything was signed.')) }, SEAL_MS)
        more = (id, message) => {
          try {
            if (left === 0) return
            tell({ to: id, answer: answer(message) })
            if (--left === 0) { clearTimeout(late); resolve() }
          } catch (error) { left = 0; clearTimeout(late); reject(error) }
        }
        begin()
      }).finally(() => { more = undefined; end() })
    }
  }
}

/** What the person can do nothing about goes to whoever serves the window. */
const known = (error: unknown): void => { if (!(error instanceof NotShown || error instanceof PasskeyError)) console.error(error) }
const wordsOf = (error: unknown): string => (error instanceof NotShown || error instanceof PasskeyError ? error.message : 'Something went wrong here. Nothing more was approved.')
