/**
 * A second way in, and back in, through the approval window (docs/APPROVALS.md, "A second way in"): a passkey elsewhere, or a recovery code on paper.
 *
 * The keys are made here, or typed in here, and it is the window that puts them into what is signed: a page says which account or log it is about and gets
 * finished bytes. It names no new key, sees no code, and what other keys it says are there stand on the screen before anybody agrees.
 */
import { bytesToHex, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { codeSecret, newCode } from './approval-code.js'
import { drawShown, drawStep, NotShown, type Shown, type ShownStep, type ShownWrite } from './approval-view.js'
import type { AskedFor, ApprovalKind } from './approval-window.js'
import { askPasskey, createPasskey, PasskeyError, type PasskeyAnswer, type PasskeyPurpose, type PasskeyRegistration, type PasskeySecret, type PasskeySignature } from './passkey.js'

/**
 * What the key is for that approves in the log that `creator` began. Not by the log's own id: that comes out of its genesis, which names the key. A page may say another
 * creator than the log's: then a key signs that this log doesn't know. No page gets it, and nothing else is derived for this purpose (docs/APPROVALS.md).
 */
export const approvalPurpose = (creator: string): PasskeyPurpose => ['approve', creator]

/** `add`: by a passkey that is there. `recover`: by the recovery code, for a new passkey. `stop`: a recovery that waits, by any passkey that is there. */
export type WayAct = 'add' | 'recover' | 'stop'

/** What a page asks for (`ApprovalWindow.request('ways', …)`). */
export interface WaysAsked {
  readonly act: WayAct
  /** All that one yes is for: an account, and who signs for the log, say. `kind`: one with `ways`; `creator`: whoever began the log that its keys are for. */
  readonly parts: readonly { readonly kind: string; readonly creator: string; readonly of: unknown }[]
  /** With `add`: what the person came for. It is approved first, its answer goes back whatever they choose then, and its passkey is the one that is there. */
  readonly first?: { readonly kind: string; readonly of: unknown }
}
/** What it gets. `parts`: what each kind's `yes` gave, in order; null: not now. */
export interface WaysAnswer { readonly first: unknown; readonly parts: readonly unknown[] | null }

export interface WayKey { readonly id: Uint8Array; readonly publicKey: Uint8Array }
/** A passkey's key and a recovery code's, where there is one. */
export interface Ways<Key> { readonly passkey?: Key; readonly code?: Key }
export interface WayAsked extends AskedFor {
  readonly act: WayAct
  /** Who says it: the passkey (`add`, `stop`), the code, or both (`recover`). */
  readonly held: Ways<WayKey>
  /** Made here just now. These are to count, and no others that weren't there. */
  readonly made: Ways<WayKey>
  /** By this device's clock. */
  readonly now: number
}
export interface WayShown {
  readonly shown: ShownWrite
  /** Whoever else counts when it is done, by their keys' ids (hex): all but `held` and `made`. The person is shown each. */
  readonly others: readonly { readonly id: string; readonly as: 'passkey' | 'code' | 'other' }[]
  /** How long it waits, in which a passkey that is there can stop it. 0: it holds at once. */
  readonly waitMs: number
  /** Sign it, by `held` and by `made`: a key that signed is one that works. The seeds are wiped after it. */
  yes(keys: { readonly held: Ways<WaySigner>; readonly made: Ways<WaySigner> }): Promise<unknown>
}
export interface WaySigner { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
/** How an `ApprovalKind` changes whose keys count. */
export type WayReader = (asked: WayAsked) => Promise<WayShown>

export interface WaysRun {
  readonly root: HTMLElement
  readonly origin: string
  readonly of: unknown
  readonly object: AskedFor['object']
  readonly kinds: readonly ApprovalKind[]
  readonly passkey: { readonly rpId: string; readonly name: string }
  readonly settleMs: number
  /** What went wrong, in words for the person. */
  readonly wordsOf: (error: unknown) => string
  /** `first` was approved: from now on a window that is closed has still said so. */
  readonly begun: (answer: WaysAnswer) => void
}

const MAX_PARTS = 4
const LOSE = 'If you lose this passkey, you lose what is here'
const NOT_NOW = { text: 'Not now', className: 'approval-no' }

/** A passkey that somebody just used. */
export interface UsedPasskey { readonly secret: PasskeySecret; readonly synced: boolean; readonly credential: string }
/** Their passkey, in the click that asked for it, or a new one. Null: nobody confirmed, which they may do again. */
export async function usePasskey({ rpId, name }: WaysRun['passkey'], make: boolean, say: (text: string) => void): Promise<UsedPasskey | null> {
  try {
    return used(make ? await createPasskey({ rp: { id: rpId, name }, user: { name, displayName: name } }, { secret: true }) : await askPasskey({ rpId }, { secret: true }))
  } catch (error) { return refused(error, say) }
}
const used = ({ answer, secret, synced }: PasskeyAnswer<PasskeySignature | PasskeyRegistration>): UsedPasskey => ({ secret: secret!, synced, credential: answer.id })
function refused(error: unknown, say: (text: string) => void): null {
  if (!(error instanceof PasskeyError) || error.code === 'failed') throw error
  say(error.code === 'unsupported' ? 'This passkey can\'t approve anything, since it gives no secret. Use one on your phone.'
    : error.code === 'exists' ? 'There is a passkey for this already where you looked. Use that one, or make the other somewhere else.' : 'Nobody confirmed. Nothing was approved.')
  return null
}

const isId = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v)
const unreadable = () => new NotShown('The page asks for something that can\'t be read.')
interface Part { readonly kind: string; readonly creator: string; readonly of: unknown; readonly ways: WayReader }
function readAsked(of: unknown, kinds: readonly ApprovalKind[]): { readonly act: WayAct; readonly parts: readonly Part[]; readonly first?: { readonly kind: ApprovalKind; readonly of: unknown } } {
  const { act, parts, first } = (of ?? {}) as Record<keyof WaysAsked, unknown>
  if ((act !== 'add' && act !== 'recover' && act !== 'stop') || !Array.isArray(parts) || parts.length === 0 || parts.length > MAX_PARTS) throw unreadable()
  const read = (parts as unknown[]).map((part): Part => {
    const { kind, creator, of } = (part ?? {}) as Record<string, unknown>, ways = kinds.find(k => k.kind === kind)?.ways
    if (!isId(creator)) throw unreadable()
    if (ways === undefined) throw new NotShown('This window doesn\'t know what the page asks for.')
    return { kind: kind as string, creator, of, ways }
  })
  if (first === undefined) return { act, parts: read }
  const { kind, of: what } = (first ?? {}) as Record<string, unknown>, known = kinds.find(k => k.kind === kind)
  if (act !== 'add' || known === undefined) throw new NotShown('This window doesn\'t know what the page asks for.')
  return { act, parts: read, first: { kind: known, of: what } }
}

/** What this window made or used at its own address, by the log's creator, so that it knows them again. Public ids alone; where nothing can be kept, every other key is one it hasn't seen. */
type Known = Readonly<Record<string, 'passkey' | 'code'>>
const knownAt = (creator: string): string => `chronolog/ways/${creator}`
function knownOf(creator: string): Known {
  try { return JSON.parse(localStorage.getItem(knownAt(creator)) ?? '{}') as Known } catch { return {} }
}
function learn(creator: string, keys: readonly Ways<WayKey>[]): void {
  const more = keys.flatMap(({ passkey, code }) => [...(passkey === undefined ? [] : [[bytesToHex(passkey.id), 'passkey']]), ...(code === undefined ? [] : [[bytesToHex(code.id), 'code']])])
  try { localStorage.setItem(knownAt(creator), JSON.stringify({ ...knownOf(creator), ...Object.fromEntries(more) as Known })) } catch { /* It only helps to recognize them */ }
}

const both = async <A, B>({ passkey, code }: Ways<A>, of: (key: A) => B | Promise<B>): Promise<Ways<B>> =>
  ({ ...(passkey === undefined ? {} : { passkey: await of(passkey) }), ...(code === undefined ? {} : { code: await of(code) }) })
async function signerOf(secret: PasskeySecret, creator: string): Promise<WaySigner> {
  const signingSeed = await secret.derive(approvalPurpose(creator))
  return { publicKey: mldsa65PublicKeyFromSeedSync(signingSeed), signingSeed }
}
const wipe = ({ passkey, code }: Ways<WaySigner>): void => { passkey?.signingSeed.fill(0); code?.signingSeed.fill(0) }
const sameSecret = async (a: PasskeySecret, b: PasskeySecret): Promise<boolean> => {
  const [x, y] = await Promise.all([a, b].map(s => s.derive(['approve', 'the same?'])))
  return bytesToHex(x!) === bytesToHex(y!)
}
const dated = (ms: number): string => new Date(ms).toLocaleString('en-GB', { dateStyle: 'full', timeStyle: 'short' })

/** Go through it with the person. Null: they said no, or not now with nothing else to answer. */
export async function runWays({ root, origin, of, object, kinds, passkey: host, settleMs, wordsOf, begun }: WaysRun): Promise<WaysAnswer | null> {
  const { act, parts, first } = readAsked(of, kinds)
  type Choice<T> = Omit<ShownStep['buttons'][number], 'run'> & { readonly run: (say: (text: string) => void, typed: string) => T | null | Promise<T | null> }
  /** One screen. What a button gives is what comes of it; null, and it stays. */
  const ask = <T>({ buttons, ...step }: Omit<ShownStep, 'buttons'> & { readonly buttons: readonly Choice<T>[] }): Promise<T> => new Promise(resolve => {
    const view = drawStep(root, {
      origin, settleMs, failed: error => { view.say(wordsOf(error)) },
      step: { ...step, buttons: buttons.map(({ run, ...button }) => ({ ...button, run: async typed => { const got = await run(text => { view.say(text) }, typed); if (got !== null) resolve(got) } })) },
    })
  })
  /** What is signed, whole. */
  const approve = <T>(shown: Shown, yes: (make: boolean, say: (text: string) => void) => Promise<T | null>): Promise<T | null> => new Promise((resolve, reject) => {
    const view = drawShown(root, {
      origin, shown, settleMs, failed: reject, decline: () => { resolve(null) },
      async approve(make) { const got = await yes(make, text => { view.say(text) }); if (got !== null) resolve(got) },
    })
  })

  let answer: unknown = null, mine: UsedPasskey | undefined
  if (first !== undefined) {
    const { shown, yes } = await first.kind.show({ origin, of: first.of, object })
    const got = await approve(shown, async (make, say) => {
      const key = await usePasskey(host, make, say)
      return key === null ? null : { key, agreed: await yes(key.secret) }
    })
    if (got === null) return null
    if (got.agreed.then !== undefined) { got.agreed.then.end(); throw new NotShown('The page asks for two things that can\'t go together. Nothing was approved.') }
    mine = got.key
    answer = got.agreed.answer
    begun({ first: answer, parts: null })
  }
  try {
    const signed = await change()
    return signed === null && first === undefined ? null : { first: answer, parts: signed }
  } catch (error) {
    if (first === undefined) throw error
    // What they came for stands, whatever became of this
    return await ask({ title: 'Nothing was added', text: [`What you approved before stands. ${wordsOf(error)}`], buttons: [{ text: 'Close', className: 'approval-no', run: () => ({ first: answer, parts: null }) }] })
  }

  async function change(): Promise<readonly unknown[] | null> {
    if (act === 'recover') {
      const code = await typeCode('Get back in with your recovery code', ['Type it here and nowhere else. No page needs it, and nobody has a reason to ask you for it.'])
      if (code === null) return null
      const back = await newWay()
      return back === null ? null : review({ code, ...(back.held === undefined ? {} : { passkey: back.held }) }, { passkey: back.made })
    }
    mine ??= await ask<UsedPasskey | 'no'>({
      title: act === 'add' ? 'Add a second way in?' : 'Stop a recovery?',
      text: [act === 'add' ? 'Then a lost passkey doesn\'t cost you what is here. Use the passkey that you have first.' : 'Somebody asked with a recovery code for a new passkey. Any of your passkeys can stop this.'],
      buttons: [{ text: 'Use my passkey', className: 'approval-yes', run: say => usePasskey(host, false, say) }, { ...NOT_NOW, run: () => 'no' as const }],
    }).then(got => (got === 'no' ? undefined : got))
    if (mine === undefined) return null
    const held = mine
    if (act === 'stop') return review({ passkey: held.secret }, {})
    let made: Ways<PasskeySecret> = {}
    while (made.passkey === undefined || made.code === undefined) {
      const some = made.passkey !== undefined || made.code !== undefined
      const next = await ask<'passkey' | 'code' | 'on'>({
        title: some ? 'Add another way in as well?' : LOSE,
        ...(held.synced || some ? {} : { warnings: ['This passkey is on one device alone. If that is lost or breaks, nobody can bring back what is here. Add a second way in now.'] }),
        text: [
          ...(some ? [made.passkey === undefined ? 'Your recovery code is ready.' : 'Your second passkey works.'] : held.synced ? ['Your password manager keeps a copy of it. Whoever loses that account as well has nothing left.'] : []),
          ...(made.passkey === undefined ? ['A second passkey, on another device, gets you in at once.'] : []),
          ...(made.code === undefined ? ['A recovery code, on paper, gets you a new passkey after some days of waiting. Any of your passkeys can stop that.'] : []),
        ],
        buttons: [
          ...(some ? [{ text: 'Go on', className: 'approval-yes', run: () => 'on' as const }] : []),
          ...(made.passkey === undefined ? [{ text: 'Make a second passkey', className: 'approval-make', run: () => 'passkey' as const }] : []),
          ...(made.code === undefined ? [{ text: 'Write down a recovery code', className: 'approval-code-new', run: () => 'code' as const }] : []),
          ...(some ? [] : [{ ...NOT_NOW, run: () => 'on' as const }]),
        ],
      })
      if (next === 'on') {
        if (some) break
        return null
      }
      const got = next === 'passkey' ? await secondPasskey(held) : await writtenCode()
      if (got !== null) made = { ...made, [next]: got }
    }
    return review({ passkey: held.secret }, made)
  }

  /** A passkey made here, and used once: what relies on it later relies on just that. Null: back. */
  async function makePasskey(title: string, text: readonly string[], user: string, others: readonly UsedPasskey[]): Promise<PasskeySecret | null> {
    const made = await ask<PasskeyRegistration | 'back'>({
      title, text, buttons: [{
        text: 'Make the passkey', className: 'approval-yes', run: async say => {
          try {
            return (await createPasskey({ rp: { id: host.rpId, name: host.name }, user: { name: user, displayName: user }, ...(others.length === 0 ? {} : { excludeCredentials: others.map(o => ({ type: 'public-key', id: o.credential })) }) }, { secret: 'later' })).answer
          } catch (error) { return refused(error, say) }
        },
      }, { text: 'Back', className: 'approval-no', run: () => 'back' as const }],
    })
    if (made === 'back') return null
    const works = await ask<PasskeySecret | 'back'>({
      title: 'Now use the new passkey once', text: ['Then it is sure to work when you need it.'],
      buttons: [{
        text: 'Use the new passkey', className: 'approval-yes', run: async say => {
          try {
            const { secret } = await askPasskey({ rpId: host.rpId, allowCredentials: [{ type: 'public-key', id: made.id, transports: made.response.transports }] }, { secret: true })
            for (const other of others) if (await sameSecret(secret!, other.secret)) { say('This is the passkey that you have already. Make the other on another device.'); return null }
            return secret
          } catch (error) { return refused(error, say) }
        },
      }, { text: 'Back', className: 'approval-no', run: () => 'back' as const }],
    })
    return works === 'back' ? null : works
  }
  function secondPasskey(held: UsedPasskey): Promise<PasskeySecret | null> {
    return makePasskey('Make a second passkey', ['Make it somewhere else than the first: on your phone, on a security key, or in another password manager. On the same device both would be lost together.'], `${host.name} (second)`, [held])
  }

  /** A new code, written down and typed in again. Null: back. */
  async function writtenCode(): Promise<PasskeySecret | null> {
    const code = await newCode(), secret = await codeSecret(code.join(''))
    for (;;) {
      const wrote = await ask<boolean>({
        title: 'Write down this recovery code', code,
        text: ['Write it on paper, and keep that somewhere else than your devices. It is shown only now.', 'Whoever has it can ask for a passkey in your place, so show it to nobody. You type it only into this window, never into a page.'],
        buttons: [{ text: 'I wrote it down', className: 'approval-yes', run: () => true }, { text: 'Back', className: 'approval-no', run: () => false }],
      })
      if (!wrote) return null
      const typed = await typeCode('Type the code from your paper', ['So it is sure that it is right there.'], 'Show it again', secret)
      if (typed !== null) return typed
    }
  }

  async function typeCode(title: string, text: readonly string[], no = 'Don\'t', only?: PasskeySecret): Promise<PasskeySecret | null> {
    const typed = await ask<PasskeySecret | 'no'>({
      title, text, field: { label: 'Recovery code', hint: '32 characters in eight groups of four. Small letters are fine, and so is leaving out the spaces.' },
      buttons: [{
        text: 'Go on', className: 'approval-yes', run: async (_, typed) => {
          const secret = await codeSecret(typed)
          if (only !== undefined && !await sameSecret(secret, only)) throw new NotShown('This is another code than the one that was shown. Look at your paper again.')
          return secret
        },
      }, { text: no, className: 'approval-no', run: () => 'no' as const }],
    })
    return typed === 'no' ? null : typed
  }

  /** Back in by the code: a new passkey, and one that is still there if they have it. */
  async function newWay(): Promise<{ readonly made: PasskeySecret; readonly held?: PasskeySecret } | null> {
    let still: UsedPasskey | undefined
    for (;;) {
      const next = await ask<UsedPasskey | 'make' | 'no'>({
        title: 'Make a new passkey',
        text: [still === undefined ? 'With the code alone it counts after some days, in which any of your passkeys can stop it. If you still have one of them, use it too, and it counts at once.' : 'With the code and the passkey that you still have, the new one counts at once.'],
        buttons: [
          { text: 'Make a new passkey', className: 'approval-yes', run: () => 'make' as const },
          ...(still === undefined ? [{ text: 'Use a passkey that I still have', className: 'approval-make', run: (say: (text: string) => void) => usePasskey(host, false, say) }] : []),
          { text: 'Don\'t', className: 'approval-no', run: () => 'no' as const },
        ],
      })
      if (next === 'no') return null
      if (next !== 'make') { still = next; continue }
      const made = still === undefined ? await makePasskey('Make a new passkey', ['Make it on a device that you will keep.'], host.name, []) : await secondPasskey(still)
      if (made !== null) return { made, ...(still === undefined ? {} : { held: still.secret }) }
    }
  }

  async function review(held: Ways<PasskeySecret>, made: Ways<PasskeySecret>): Promise<readonly unknown[] | null> {
    const now = Date.now(), all = await Promise.all(parts.map(async ({ creator, of, ways }) => {
      const keyOf = async (secret: PasskeySecret): Promise<WayKey> => {
        const { publicKey, signingSeed } = await signerOf(secret, creator)
        signingSeed.fill(0)
        return { id: principalIdSync(publicKey), publicKey }
      }
      const keys = { held: await both(held, keyOf), made: await both(made, keyOf) }
      return { creator, ...keys, way: await ways({ origin, of, object, act, now, ...keys }) }
    }))
    const shown = all.map(part => wayShown(act, now, knownOf(part.creator), part)), waits = all.some(({ way }) => way.waitMs > 0)
    return approve({ writes: shown, yes: act === 'stop' ? 'Stop it' : act === 'add' ? 'Add it' : waits ? 'Begin the recovery' : 'Let the new passkey in' }, async () => {
      const signers = await Promise.all(parts.map(async ({ creator }) => ({ held: await both(held, secret => signerOf(secret, creator)), made: await both(made, secret => signerOf(secret, creator)) })))
      try {
        const signed = await Promise.all(all.map(({ way }, i) => way.yes(signers[i]!)))
        for (const { creator, held, made } of all) learn(creator, [held, made])
        return signed
      } finally { for (const { held, made } of signers) { wipe(held); wipe(made) } }
    })
  }
}

/** One part as it is shown: what its kind says, and beside it what the window itself knows of every key that counts from then on, and from when. */
export function wayShown(act: WayAct, now: number, known: Known, { held, made, way: { shown, others, waitMs } }: { readonly held: Ways<WayKey>; readonly made: Ways<WayKey>; readonly way: WayShown }): ShownWrite {
  if (!Number.isSafeInteger(waitMs) || waitMs < 0 || !others.every(({ id }) => isId(id))) throw unreadable()
  const hex = ({ passkey, code }: Ways<WayKey>): string[] => [passkey, code].flatMap(key => (key === undefined ? [] : [bytesToHex(key.id)])), after = new Set([...hex(held), ...hex(made), ...others.map(o => o.id)])
  const names = { passkey: 'passkey', code: 'recovery code', other: 'key' }, strange = others.filter(({ id }) => !Object.hasOwn(known, id)), ends = act === 'stop' ? [] : Object.entries(known).filter(([id]) => !after.has(id))
  return {
    ...shown,
    facts: [
      ...(made.passkey === undefined ? [] : [['New passkey, made here', bytesToHex(made.passkey.id)] as const]), ...(made.code === undefined ? [] : [['New recovery code, made here', bytesToHex(made.code.id)] as const]),
      ...(act === 'stop' ? [] : [['It counts', waitMs === 0 ? 'at once' : `from ${dated(now + waitMs)}`] as const]),
      ...shown.facts, ...others.map(({ id, as }) => [`Counts as well, as a ${names[as]}`, id] as const),
    ],
    warnings: [
      ...(waitMs === 0 || act === 'stop' ? [] : [`${act === 'recover' ? 'The new passkey counts' : 'This counts'} from ${dated(now + waitMs)}. Until then any of your passkeys can stop this.`]),
      ...strange.map(({ id, as }) => `The page says that the ${names[as]} ${id} counts already. This window has never seen it. If you don't know whose it is, don't go on: it could take what is here.`),
      ...ends.map(([id, as]) => `Your ${names[as]} ${id} counts no more after this.`),
      ...(act === 'stop' ? ['If it wasn\'t you who asked for this, somebody has your recovery code. Add a new one after this, and the old one counts no more.'] : []),
      ...shown.warnings ?? [],
    ],
  }
}
