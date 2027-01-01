/**
 * Runs an app apart from the key and the log: in a Worker of its own, made of the app's text alone. It is at a `data:` address and so has no origin: it can't open the page's databases,
 * where the device's keys are. An app that crashes or never comes to an end stops there, and the log goes on.
 */
import type { AppModule } from './app.js'
import type { Part } from './proofs.js'
import { serveView, VIEWS_WITH, type PortLike } from './app-side.js'

/**
 * An app as this device made it. `code`: the text of the module, or null in a test without a browser. `twin`: the same without shortcuts, by which the Guard checks each thing that goes out
 * (`CommandGuard`). `proofs`: what this device knows of it.
 */
export interface Loaded { readonly lean: AppModule; readonly code: string | null; readonly twin: AppModule | null; readonly proofs?: () => Promise<readonly Part[]> }
export interface Apart { readonly port: PortLike; close(): void }

/** What the Worker runs. What packs `serveView` may have put calls of `__name` into it, which only names functions. */
export const apartCode = (code: string): string => `${code}
{ const __name = f => f, serve = ${serveView.toString()};
self.onmessage = e => { for (const port of e.ports) serve({ ${VIEWS_WITH.join(', ')} }, port); }; }
`

/** The app for all tabs that show it: one Worker, as long as there is such a tab. */
export class AppHost {
  #worker: Worker | null = null
  readonly #tabs = new Set<(why: string) => void>()
  constructor(readonly loaded: Loaded) {}

  /** `gone`: hears why, if the app stops. */
  open(gone: (why: string) => void): Apart {
    const { port1, port2 } = new globalThis.MessageChannel(), told = (why: string) => { gone(why) }
    this.#to(port2)
    this.#tabs.add(told)
    return { port: port1, close: () => { port1.close(); if (this.#tabs.delete(told) && this.#tabs.size === 0) this.#end() } }
  }
  /** Nothing of the app runs after this. */
  stop(why: string): void {
    this.#end()
    const all = [...this.#tabs]
    this.#tabs.clear()
    for (const gone of all) gone(why)
  }

  #to(port: MessagePort): void {
    const { lean, code } = this.loaded
    // Node has no Worker of this kind. A browser that has none runs no app: there is no way around it
    if (typeof Worker === 'undefined' && typeof process !== 'undefined') { serveView(lean, port); return }
    if (code === null) throw new Error('An app runs apart in a browser, and for that its text is needed')
    if (!this.#worker) {
      this.#worker = new Worker(`data:text/javascript;charset=utf-8,${encodeURIComponent(apartCode(code))}`, { type: 'module', name: 'app' })
      this.#worker.onerror = event => { event.preventDefault(); this.stop(event.message || 'The app could not be started') }
    }
    this.#worker.postMessage(null, [port])
  }
  #end(): void { this.#worker?.terminate(); this.#worker = null }
}
