/// <reference lib="dom" />
/**
 * What a tab does for a signature of somebody's passkey: it opens the approval window, which is on another origin, passes on what the Worker asks, and what comes back. It can't
 * read or change what is signed there without the window or the Worker noticing, so nothing here is trusted with more than showing up.
 *
 * A browser opens a window only in a click. Mostly the press that sent something still counts. If it doesn't any more, a button of its own asks for one.
 */
import { openApproval, type ApprovalWindow } from '@chronolog/peer-session/approval'
import { createElement, useId, useLayoutEffect, useRef, useSyncExternalStore, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import type { Asked, PasskeyHere } from '../device.js'

type Call = (name: string, args: unknown[]) => Promise<unknown>
interface Waits { readonly title: string; readonly says: string; readonly yes: string; readonly go: () => void; readonly no: (() => void) | null }

const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error)), KEPT = 'ui/passkey/'
const toHex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join(''), fromHex = (s: string) => Uint8Array.from(s.match(/../gu) ?? [], x => Number.parseInt(x, 16))

export class Approvals {
  readonly #call: Call; readonly #tab: string; readonly #url: string | undefined
  readonly #hear = new Set<() => void>()
  readonly #open = new Set<ApprovalWindow>()
  #waits: readonly Waits[] = []; #trouble: string | null = null
  constructor(call: Call, tab: string, url: string | undefined) { this.#call = call; this.#tab = tab; this.#url = url }

  on = (tell: () => void): (() => void) => { this.#hear.add(tell); return () => { this.#hear.delete(tell) } }
  waits = (): Waits | null => this.#waits[0] ?? null
  trouble = (): string | null => this.#trouble
  #tell(): void { for (const tell of this.#hear) tell() }
  #done(it: Waits): void { this.#waits = this.#waits.filter(x => x !== it); this.#trouble = null; this.#tell() }

  /** In the click itself. */
  async #through<T>(use: (window: ApprovalWindow) => Promise<T>): Promise<T> {
    if (this.#url === undefined) throw new Error('This page has no approval window.')
    const window = openApproval({ url: this.#url })
    this.#open.add(window)
    try { return await use(window) } finally { this.#open.delete(window) }
  }

  asked({ id, kind, of }: Asked): void {
    const answer = (is: unknown, why: string | null) => { this.#call('app.answer', [this.#tab, id, is, why]).catch((error: unknown) => console.error(error)) }
    let busy = false
    const go = () => {
      if (busy) return Promise.resolve()
      busy = true
      return this.#through(window => window.request(kind, of)).then(is => { answer(is, null) }).finally(() => { busy = false })
    }
    const later = () => {
      const it: Waits = { title: 'Confirm with your passkey', says: 'A window opens and says what you sign. Compare it with what you pressed here.', yes: 'Open it',
        go: () => {
          if (busy) return
          go().then(() => { this.#done(it) }, (error: unknown) => { if (blocked(error)) { this.#trouble = reason(error); this.#tell() } else { this.#done(it); answer(null, reason(error)) } })
        },
        no: () => { this.#done(it); answer(null, 'Nobody approved it.') } }
      this.#waits = [...this.#waits, it]; this.#tell()
    }
    if (!navigator.userActivation.isActive) return later()
    go().catch((error: unknown) => { if (blocked(error)) later(); else answer(null, reason(error)) })
  }

  /** Before the app can show anything: whose it is. The key is public, and this device keeps it. An app over several logs has a key in each: one after the other. `last`: the one before. */
  async passkey(last: string | null = null): Promise<void> {
    const here = await this.#call('app.passkey', [this.#tab]) as PasskeyHere | null
    if (!here || here.has || here.creator === last) return
    const use = async (key: Uint8Array) => { await this.#call('app.usePasskey', [this.#tab, key]); await this.passkey(here.creator) }
    let kept: string | null
    try { kept = localStorage.getItem(KEPT + here.creator) } catch { kept = null }
    if (kept !== null) {
      try {
        const bytes = fromHex(kept)
        if (bytes.length > 0 && kept.length === bytes.length * 2) {
          await use(bytes)
          return
        }
      } catch {
        // Evict corrupted/incompatible cached key and fall through to prompt
      }
      try { localStorage.removeItem(KEPT + here.creator) } catch { /* ignore */ }
    }
    let busy = false
    const it: Waits = { title: 'Use your passkey here', says: 'What you have here is your passkey\u2019s. This page never gets it: a window of its own shows what is to be signed, and signs it.', yes: 'Use my passkey', no: null,
      go: () => {
        if (busy) return
        busy = true
        this.#through(window => window.key(here.creator as Parameters<ApprovalWindow['key']>[0])).then(async ({ publicKey }) => {
          await use(publicKey)
          try { localStorage.setItem(KEPT + here.creator, toHex(publicKey)) } catch { /* ignore */ }
          this.#done(it)
        }).catch((error: unknown) => { this.#trouble = reason(error); this.#tell() }).finally(() => { busy = false })
      } }
    this.#waits = [...this.#waits, it]; this.#tell()
  }
  close(): void { for (const window of this.#open) window.close(); this.#waits = []; this.#hear.clear() }
}
const blocked = (error: unknown): boolean => (error as { code?: unknown } | null)?.code === 'blocked'

/** Beside the page, as the Guard's own sheet is. `vars`: the colours that the page chose. */
export function ApprovalSheet({ approvals, vars }: { readonly approvals: Approvals; readonly vars: object | undefined }): ReactNode {
  const it = useSyncExternalStore(approvals.on, approvals.waits), trouble = useSyncExternalStore(approvals.on, approvals.trouble)
  return it && createElement(Asking, { it, trouble, vars })
}
/** It goes as a whole: only what is closed while it is still in the page gives the focus back to where it was. */
function Asking({ it, trouble, vars }: { readonly it: NonNullable<ReturnType<Approvals['waits']>>; readonly trouble: ReturnType<Approvals['trouble']>; readonly vars: object | undefined }): ReactNode {
  const ref = useRef<HTMLDialogElement | null>(null), title = useId()
  useLayoutEffect(() => {
    const d = ref.current
    if (!d) return
    d.showModal()
    return () => { d.close() }
  }, [it])
  return createPortal(createElement('dialog', { ref, lang: 'en', className: 'ui-guard-sheet', style: vars, 'data-approval': '', 'aria-labelledby': title, onCancel: (e: Event) => { e.preventDefault(); it.no?.() }, onClose: () => { if (ref.current?.open !== false) return; if (it.no) it.no(); else ref.current.showModal() } },
    createElement('div', { className: 'ui-guard-said' }, createElement('h2', { className: 'ui-guard-title', id: title }, it.title), createElement('p', null, it.says), trouble !== null && createElement('p', { role: 'alert' }, trouble)),
    createElement('div', { className: 'ui-guard-actions' },
      it.no && createElement('button', { type: 'button', className: 'ui-guard-cancel', onClick: it.no }, 'Cancel'),
      createElement('button', { type: 'button', className: 'ui-guard-confirm', onClick: it.go }, it.yes))), document.body)
}
