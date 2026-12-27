/**
 * What an owner does to a page itself, whatever app it runs (`lean/Owner.lean`): who is on it, who may join, and which version of the app it is. Whoever runs the page brings its own list
 * of people and its own ways (`Members`), and the log says which versions there are (`release.ts`).
 */
import type { LogApplicationSession } from '@chronolog/peer-session/log-service'
import { casRef, parseCasRef } from '@chronolog/peer-session/kernel'
import { noLedger, ofTopic, together, type MakeWorld } from './device.js'
import { leaveRelease, takeRelease, waiting } from './release.js'
import type { Data } from './translate.js'

/** `Members.Role`. */
export type Role = 'administrator' | 'writer' | 'reader'
/** Who is on the page, as whoever runs the page keeps them. Each of its ways rejects with why not, or gives a text if it is done but for something. */
export interface Members {
  /** All others that this device's person can act on, by their account. `name`: what they call themselves on the log. */
  people(): readonly { readonly who: string; readonly name: string; readonly role: Role }[]
  /** They are out with all of their devices, until somebody lets them back in. */
  remove(who: string): Promise<unknown>
  /** That is what they may do from now on, on all of their devices. */
  setRole(who: string, role: Role): Promise<unknown>
  /** Those that somebody can still join with. `until`: when it ends. */
  invitations(): readonly { readonly id: string; readonly role: Role; readonly uses: number; readonly used: number; readonly until: number }[]
  /** `link`: what it is joined with. The log doesn't have it. */
  invite(asked: { readonly role: Role; readonly uses: number; readonly days: number }): Promise<{ readonly id: string; readonly link: string }>
  withdraw(id: string): Promise<unknown>
}
/** The page's app, its topic and the topic of its releases. */
export interface OwnedPage { readonly module: string; readonly topic: string; readonly releases: string }

const DAY = 86_400_000, USES = { one: 1, ten: 10, hundred: 100 } as const, DAYS = { day: 1, week: 7, month: 30 } as const
/** `Owner.Command`. */
export type OwnerCommand = readonly ['people', readonly ['remove', who: string] | readonly ['role', who: string, to: Role]]
  | readonly ['invites', readonly ['invite', Role, keyof typeof USES, keyof typeof DAYS] | readonly ['withdraw', id: string]]
  | readonly ['release', readonly ['take', release: string, words: string] | readonly ['leave', release: string]]
const operation = (): string => Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2, '0')).join('')
const number = (ref: string): string => parseCasRef(ref)

/** A part of a page's world. `page`: null where the app can't be let in here, as on a page that has it built in. `called`: what somebody is called who has given a name in the app itself. */
export function ownerOf(app: LogApplicationSession, members: Members, page: OwnedPage | null, called: () => Promise<ReadonlyMap<string, string>> = async () => new Map()): {
  known(): Promise<{ readonly [part: string]: Data }>
  send(command: OwnerCommand): Promise<string | null>
} {
  // The link that this device made last. It is nowhere else, and gone with this Worker
  let made: { readonly id: string; readonly link: string } | null = null
  return {
    async known() {
      const lets = app.can('admit'), names = await called(), now = Date.now(), is = page && app.can('bind') ? await waiting(app, page.releases) : null
      const there = lets ? members.invitations().map(({ id, role, uses, used, until }) => ({ id, role, uses, used, days: Math.max(1, Math.ceil((until - now) / DAY)) })) : []
      if (made && !there.some(i => i.id === made!.id)) made = null
      const nameOf = (who: string): string => names.get(who) ?? app.members().find(m => (m.accountId ?? m.principalHex) === who)?.displayName ?? ''
      return {
        people: { admin: lets, people: lets ? members.people().map(({ who, name, role }) => ({ who, name: names.get(who) ?? name, role })) : [] },
        invites: { admin: lets, there, made: made?.link ?? null },
        release: { admin: is !== null, now: is ? number(is.now) : '',
          waits: is?.waits ? { release: number(is.waits.release), words: number(is.waits.spec), by_: is.waits.by, name: nameOf(is.waits.by), changes: is.waits.changes } : null },
      }
    },
    async send([part, command]) {
      const said = (is: unknown): string | null => (typeof is === 'string' ? is : null)
      try {
        if (part === 'people') return said(command[0] === 'remove' ? await members.remove(command[1]) : await members.setRole(command[1], command[2]))
        if (part === 'invites') {
          if (command[0] === 'withdraw') return said(await members.withdraw(command[1]))
          made = await members.invite({ role: command[1], uses: USES[command[2]], days: DAYS[command[3]] })
          return null
        }
        if (!page) return 'This page has its app built in'
        if (command[0] === 'leave') await leaveRelease(app, page.releases, casRef(command[1]), operation())
        else await takeRelease(app, { releases: page.releases, rules: page.topic, module: page.module }, { release: casRef(command[1]), spec: casRef(command[2]) }, operation)
        return null
      } catch (error) { return error instanceof Error ? error.message : String(error) }
    },
  }
}

/** What an app over a topic is about that has its owner's acts under it (`Owner.beside`). */
export const besideOwner = (page: OwnedPage, members: Members): MakeWorld => together(noLedger, ofTopic(page.topic), ({ app }) => {
  const itself = ownerOf(app, members, page)
  return {
    known: async () => ({ me: app.identity.id, state: await itself.known() }),
    // Who is here and who may join are in no topic
    concerns: () => true,
    send: (_, command) => itself.send(command as unknown as OwnerCommand),
    close() {},
  }
})
