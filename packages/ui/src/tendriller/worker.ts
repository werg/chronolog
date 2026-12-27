/**
 * For the Worker of a verified page (Tendriller). It has the page's key and log, and runs the app that the log took in a Worker apart from both (`apart.ts`).
 */
import { ofTopic, provedApp, type MakeWorld, type WorkerContext } from '../device.js'
import { besideOwner, type Members } from '../owner.js'
import { chosen } from '../local-verify.js'

/** `verified` in a page's configuration: the app's module in Lean, its topic, and the topic of its releases. `owner`: the app has the owner's acts under it (`Owner.beside`). */
export interface Verified { readonly module: string; readonly topic: string; readonly releases: string; readonly owner?: true }
export type { Members }
/** What an app with `owner` is about. `members`: the page's own list of people and invitations, and its ways of changing them. */
export const ownedWorld = (page: Verified, members: Members): MakeWorld => besideOwner(page, members)

/** `world`: what the app is about if that is more than its topic, such as `ownedWorld`. */
export const verifiedApp = <C extends WorkerContext>(context: C, { module, topic, releases }: Verified, world: MakeWorld<C> = ofTopic(topic)) => provedApp(chosen(releases, module), world)(context)
