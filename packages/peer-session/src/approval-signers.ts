/** A second way into a log, as the approval window has it (`approval-ways.ts`): the step that says which passkeys and recovery codes are its owner's (docs/AUTHORITY_MODEL.md §2.11). */
import { AUTHORITY_DOMAIN, bytesToHex, hexToBytes, KEY_SCHEME, type StepName } from '@chronolog/canonical'
import { areSignerChanges, type Helpers, type ProofKind, type SignerChange } from '@chronolog/authority'
import { decodeEntry, encodeEntry, readEntry, signDrafts, type EntryStatement, type LogEntry, type WholeKey } from '@chronolog/kernel'
import { NotShown, type ShownWrite } from './approval-view.js'
import type { ObjectReader } from './approval-window.js'
import type { WayAsked, WayReader, WayShown, WaySigner } from './approval-ways.js'
import { readStatement, writeStatement } from './authority-relations.js'
import type { AuthorityAssertion } from './authority-statements.js'

/** What a page says of the log, for the kind `entry` (`LogApplicationSession.whoSigns`). For `stop`: the entry that asked (`signersWaiting`). */
export type SignersWayAsked =
  | { readonly log: string; readonly step: StepName; readonly proofs: Readonly<Record<string, ProofKind>>; readonly helpers: Helpers | null; readonly waitMs: number }
  | { readonly log: string; readonly ask: string }
/** Entries of the log's authority, finished and signed, in order, as a service takes them (`LogServiceApi.submitEntries`), and the one that asks (`answerSigners`). */
export interface SignersWayAnswer { readonly entries: readonly { readonly entry: Uint8Array; readonly keys: readonly WholeKey[] }[]; readonly ask: string }

const isId = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v)
const unreadable = () => new NotShown('The page asks for something that can\'t be read.')
type Asks = Extract<AuthorityAssertion, { readonly relation: 'signers_ask' }>

async function askedIn(ask: string, object: ObjectReader): Promise<{ readonly entry: LogEntry; readonly says: Asks }> {
  const entry = readEntry(decodeEntry(await object({ entry: ask }))), [one, ...more] = entry.says, says = one === undefined ? null : readStatement(one.relation, one.value)
  if (says?.relation !== 'signers_ask' || more.length > 0) throw new NotShown('This answers something that can\'t be read.')
  return { entry, says }
}
/** Whether this says which passkeys and codes count, or yes to somebody who asked for that. A no to it is anybody's. */
export async function namesProofs(says: readonly EntryStatement[], object: ObjectReader): Promise<boolean> {
  for (const { relation, value } of says) {
    const a = readStatement(relation, value)
    if (a?.relation === 'signers_ask' && a.changes.some(c => 'proofs' in c)) return true
    if (a?.relation === 'signers_say' && 'yes' in a.word && (await askedIn(a.ask, object)).says.changes.some(c => 'proofs' in c)) return true
  }
  return false
}

const write = (log: string, origin: string, author: WaySigner, at: number, a: AuthorityAssertion, along: readonly WaySigner[] = []) => {
  const [relation, value] = writeStatement(a), [signed] = signDrafts(author, [{ log: hexToBytes(log), domain: AUTHORITY_DOMAIN, at, says: [{ relation, value }], approved: { from: origin } }], along)
  return { id: readEntry(signed!).id, entry: encodeEntry(signed!), keys: [author, ...along].map(({ publicKey }): WholeKey => [KEY_SCHEME, publicKey]) }
}

export const signersWays: WayReader = async asked => {
  const { log, ...of } = (asked.of ?? {}) as Record<string, unknown>
  if (!isId(log)) throw unreadable()
  return asked.act === 'stop' ? stops(log, of, asked) : changes(log, of, asked)
}

function changes(log: string, of: Readonly<Record<string, unknown>>, { act, held, made, origin, now }: WayAsked): WayShown {
  const { step: { number, hash } = { number: -1, hash: '' }, proofs, helpers, waitMs } = structuredClone({ ...of, step: of['step'] ?? undefined }) as { step: StepName; proofs: Record<string, ProofKind>; helpers: Helpers | null; waitMs: number }
  const was: readonly SignerChange[] = [{ proofs, helpers }]
  if (!areSignerChanges(was) || !Number.isSafeInteger(number) || number < 0 || !isId(hash) || !Number.isSafeInteger(waitMs) || waitMs < 0) throw unreadable()
  const step: StepName = { number, hash }
  const idOf = (key: { readonly id: Uint8Array } | undefined): string | undefined => (key === undefined ? undefined : bytesToHex(key.id))
  const [passkey, code, newPasskey, newCode] = [idOf(held.passkey), idOf(held.code), idOf(made.passkey), idOf(made.code)]
  if (passkey !== undefined && proofs[passkey] !== 'passkey') throw new NotShown('This passkey isn\'t one that counts for this log. Use the one that you have for it.')
  if (code !== undefined && proofs[code] !== 'code') throw new NotShown('This recovery code isn\'t the one of this log.')
  // Whoever comes back by the code lost the others, and somebody may have them. One code is enough, so a new one takes the place of the old one and of those who stood in for it
  const stay = Object.entries(proofs).filter(([id, as]) => (as === 'passkey' ? act === 'add' || id === passkey : newCode === undefined))
  const next: SignerChange = {
    proofs: Object.fromEntries([...stay, ...(newPasskey === undefined ? [] : [[newPasskey, 'passkey'] as const]), ...(newCode === undefined ? [] : [[newCode, 'code'] as const])]),
    helpers: newCode === undefined ? helpers : null,
  }
  const others = [...stay.filter(([id]) => id !== passkey && id !== code).map(([id, as]) => ({ id, as })), ...Object.keys(next.helpers?.weights ?? {}).map(id => ({ id, as: 'other' as const }))]
  const shown: ShownWrite = {
    title: act === 'add' ? 'Add a second way into this log?' : 'Get back into this log?',
    facts: [...(act === 'add' ? [['Sooner', 'if one of your devices that sign for the log agrees'] as const] : []), ['Passkeys and codes that don\'t stand here', 'count no more after this'], ['Log', log], ['After change number', String(step.number)]],
  }
  return {
    shown, others, waitMs: held.passkey !== undefined && held.code !== undefined ? 0 : waitMs,
    async yes({ held, made }) {
      const author = act === 'add' ? held.passkey! : held.code!, along = [made.passkey, made.code].filter(key => key !== undefined)
      const { id, ...first } = write(log, origin, author, now, { relation: 'signers_ask', changes: [next], step }, along), also = act === 'add' ? undefined : held.passkey
      const { id: _id, ...second } = also === undefined ? { id: '' } : write(log, origin, also, now + 1, { relation: 'signers_say', ask: id, word: { yes: true }, step })
      return { ask: id, entries: [first, ...('entry' in second ? [second] : [])] } satisfies SignersWayAnswer
    },
  }
}

async function stops(log: string, { ask }: Readonly<Record<string, unknown>>, { held, origin, object, now }: WayAsked): Promise<WayShown> {
  if (!isId(ask)) throw unreadable()
  const { entry, says: { changes: [change, ...more], step } } = await askedIn(ask, object)
  if (bytesToHex(entry.head.log) !== log) throw new NotShown('This is about another log than the page says.')
  if (change === undefined || more.length > 0 || !('proofs' in change)) throw new NotShown('This is no recovery. It is answered where the page shows who signs for the log.')
  const mine = bytesToHex(held.passkey!.id)
  return {
    others: [], waitMs: 0,
    shown: {
      title: 'Stop this recovery?',
      facts: [
        ['Asked for by the key', entry.by], ['Dated', new Date(entry.head.at!).toISOString()],
        ...Object.entries(change.proofs).filter(([id]) => id !== mine).map(([id, as]) => [`It would let count, as a ${as === 'code' ? 'recovery code' : as}`, id] as const),
        ['Log', log],
      ],
      warnings: [...(Object.hasOwn(change.proofs, mine) ? [] : ['If nobody stops it, the passkey that you just used counts no more.']), 'It stops once one of your devices that sign for the log says so too.'],
    },
    async yes({ held }) {
      const { id: _id, ...no } = write(log, origin, held.passkey!, now, { relation: 'signers_say', ask, word: { no: true }, step })
      return { ask, entries: [no] } satisfies SignersWayAnswer
    },
  }
}
