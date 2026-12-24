/** People, a log's signers, their steps and votes, for the tests of what a log shows elsewhere. */
import { bytesToHex, KEY_SCHEME, NO_STEP, principalIdSync, type StepName } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { copyBySealing, entryId, entryRoot, keysBeside, sealEntries, showPart, voteParts, type EntryPart, type VoteOut } from '@chronolog/kernel'
import { askSigners, firstSigners, saySigners, signerList, USUAL_LIST, USUAL_WAIT_MS, type SignerChange, type SignerList, type SignersState, type SignersWord } from '@chronolog/authority/signers'
import { NO_END } from '@chronolog/authority/seats'
import { walkSteps, type LogSigners, type ShownEntry, type ShownStep } from './signers.js'

export const fill = (n: number): Uint8Array => new Uint8Array(32).fill(n)
export const LOG = fill(0x11), OTHER_LOG = fill(0x12), AT = 1_766_500_000_000, F = AT - 5, A = AT - 7
export const person = (n: number) => {
  const seed = fill(n), key = mldsa65PublicKeyFromSeedSync(seed), by = principalIdSync(key)
  return { seed, key, by, id: bytesToHex(by) }
}
export type Person = ReturnType<typeof person>
export const [phone, laptop, tablet, thief, passkey, code, service] = [1, 2, 3, 4, 5, 6, 7].map(person) as [Person, Person, Person, Person, Person, Person, Person]

/** The keys that come beside what is shown, each once, those of people who signed nothing among them. */
export const KEYS = [phone, laptop, tablet, thief, passkey, code, service].map(p => [KEY_SCHEME, p.key] as const), keyOf = keysBeside(KEYS)

/** An entry as somebody is shown it: only the parts with these numbers. */
export function shown(by: Person, parts: readonly EntryPart[], { log = LOG, domain = 'authority', at = AT, only = parts.map((_, i) => i), sealing = undefined as Uint8Array | undefined } = {}): ShownEntry {
  const head = { log, domain, by: by.by, at }, seed = fill(0x5e), id = entryId(head, entryRoot(seed, parts))
  const [seal] = sealEntries([sealing === undefined ? id : copyBySealing(id, sealing), fill(0x77)], by.seed)
  return { head, parts: only.map(i => showPart(seed, parts, i)), seal: seal!, ...(sealing === undefined ? {} : { sealing }) }
}
export const idOf = (entry: ShownEntry, parts: readonly EntryPart[]): Uint8Array => entryId(entry.head, entryRoot(fill(0x5e), parts))
export const hash = (step: StepName): Uint8Array => Uint8Array.from(step.hash.match(/../gu)!, h => parseInt(h, 16))

export const usual = (...on: readonly (readonly [Person, number])[]): SignerList => signerList('rules', USUAL_LIST, Object.fromEntries(on.map(([p, weight]) => [p.id, { weight, until: NO_END, since: 0 }]))) as SignerList
export function logSigners(lists: readonly (readonly [string, SignerList])[], log = LOG): LogSigners {
  const into = new Map<string, SignerList>()
  const signers = firstSigners({ devices: { [phone.id]: 0, [laptop.id]: 0 }, proofs: { [passkey.id]: 'passkey', [code.id]: 'code' }, helpers: null, by: [service.id], waitMs: USUAL_WAIT_MS, need: null, handed: {} }, lists, { lists: into })
  return { log: bytesToHex(log), signers, lists: into, before: new Map() }
}
export interface StepSaid { readonly asks?: Person; readonly says?: readonly Person[]; readonly kinds?: ShownStep['kinds']; readonly word?: SignersWord; readonly about?: Uint8Array; readonly log?: Uint8Array; readonly domain?: string; readonly at?: number }
/** A step that the passkey asks for and the code says yes to. */
export function madeStep(changes: readonly SignerChange[], step: StepName, { asks = passkey, says = [code], kinds = {}, word = { yes: true }, about, log = LOG, domain = 'authority', at = AT }: StepSaid = {}): ShownStep {
  const parts: EntryPart[] = [['say/0', 'signers_ask', { changes, step: { number: step.number, hash: hash(step) } }]], ask = shown(asks, parts, { log, domain, at })
  return { ask, words: says.map(p => shown(p, [['say/0', 'signers_say', { ask: about ?? idOf(ask, parts), step: { number: step.number, hash: hash(step) }, word }]], { log, domain, at })), kinds }
}

export interface VoteSaid { readonly step?: StepName; readonly through?: number | null; readonly authority?: number; readonly over?: Uint8Array; readonly picture?: Uint8Array; readonly out?: VoteOut; readonly domain?: string; readonly log?: Uint8Array; readonly at?: number; readonly only?: number[]; readonly sealing?: Uint8Array }
/** The parts of a vote: after `request` come `under` and `root`, and in an early one `out`. */
export function vote(by: Person, { step = NO_STEP, through = F, authority = A, over = fill(1), domain = 'votes/app', out, only = out === undefined ? [1, 2] : [1, 2, 3], picture, ...rest }: VoteSaid = {}): ShownEntry {
  const parts: EntryPart[] = [['request', 'r'], ...voteParts({ under: step, root: { through, authority, root: over, ...(picture === undefined ? {} : { picture }) }, ...(out === undefined ? {} : { out }) })]
  if (parts.map(p => p[0]).join() !== `request,under,root${out === undefined ? '' : ',out'}`) throw new Error('a vote has other parts now')
  return shown(by, parts, { domain, only, ...rest })
}

/** What the log itself makes of a step, which knows its keys. */
export function took(start: LogSigners, changes: readonly SignerChange[], kind: 'device' | 'keyring' = 'device'): LogSigners {
  const state: SignersState = { signers: start.signers, lists: new Map(start.lists), steps: new Map(), asks: new Map(), before: new Map(start.before) }
  askSigners(start.log, state, 'ask', passkey.id, changes, start.signers.step, AT, () => kind)
  const out = saySigners(start.log, state, 'ask', 'word', code.id, { yes: true }, start.signers.step, AT, () => kind)
  if (typeof out === 'string' || !('step' in out) || out.step.number !== start.signers.step.number + 1) throw new Error('that makes no step')
  return { log: start.log, signers: state.signers, lists: state.lists, before: state.before }
}

/**
 * A log whose owner has neither passkey nor code any more (`bare`), and the tablet that came by a sign-in alone and puts the laptop out (`alone`). Then the phone says yes to that step
 * (`late`), or takes everything back (`back`).
 */
export function claimedSteps(start: LogSigners): Readonly<Record<'bare' | 'alone' | 'late' | 'back', ShownStep>> & { readonly wait: LogSigners } {
  const log = Uint8Array.from(start.log.match(/../gu)!, h => parseInt(h, 16)), bare = madeStep([{ proofs: {}, helpers: null }], start.signers.step, { log }), wait = walkSteps(start, [bare], keyOf), { step } = wait.signers
  const changes: readonly SignerChange[] = [{ admit: tablet.id, lists: { roots: 1 } }, { remove: [laptop.id] }], kinds = { [tablet.id]: 'device' } as const, over = AT + USUAL_WAIT_MS
  const { ask } = madeStep(changes, step, { asks: tablet, says: [], log }), about = idOf(ask, ask.parts.map(p => p.part))
  const days = [said(service, about, { from: AT, to: over }, over)], yes = said(phone, about, { yes: true }, over + 1)
  function said(by: Person, about: Uint8Array, word: SignersWord, at: number): ShownEntry {
    return shown(by, [['say/0', 'signers_say', { ask: about, step: { number: step.number, hash: hash(step) }, word }]], { log, at })
  }
  return {
    wait, bare, alone: { ask, words: days, kinds }, late: { ask, words: [...days, yes], kinds },
    back: madeStep([{ by: [service.id], waitMs: USUAL_WAIT_MS }], step, { asks: phone, says: [], log, at: over + 2 }),
  }
}
