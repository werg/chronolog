import type { LogApplicationSession } from '@chronolog/peer-session/log-service'
/** `verified` in a page's configuration: the app's module in Lean, its topic, and the topic of its releases. `owner`: its owner says in the app who is here, who may join and which version runs. */
export interface Verified { readonly module: string; readonly topic: string; readonly releases: string; readonly owner?: true }
export interface WorkerContext { readonly app: LogApplicationSession }
/** What an app is about, such as from `ownedWorld`. */
export interface World { readonly of: 'world' }
export type Role = 'administrator' | 'writer' | 'reader'
/** Who is on the page and who may join, as the page keeps them. Each way of changing it rejects with why not, or gives a text if something of it is not as asked. */
export interface Members {
  /** All others that this person can act on, by their account. */
  people(): readonly { readonly who: string; readonly name: string; readonly role: Role }[]
  remove(who: string): Promise<unknown>
  setRole(who: string, role: Role): Promise<unknown>
  /** Those that somebody can still join with. `until`: when it ends. */
  invitations(): readonly { readonly id: string; readonly role: Role; readonly uses: number; readonly used: number; readonly until: number }[]
  /** `link`: what it is joined with. Only this device ever has it. */
  invite(asked: { readonly role: Role; readonly uses: number; readonly days: number }): Promise<{ readonly id: string; readonly link: string }>
  withdraw(id: string): Promise<unknown>
}
/** What an app with `owner` is about: its topic, and what the owner does to the page itself. */
export function ownedWorld(verified: Verified, members: Members): World
/** All that the tab may call, and what it is told (the app itself runs in a Worker apart from this one). */
export function verifiedApp(context: WorkerContext, verified: Verified, world?: World): Promise<{
  readonly methods: Readonly<Record<string, (...args: never[]) => unknown>>
  subscribe(tell: (message: unknown) => void): () => void
  close(): void
}>
