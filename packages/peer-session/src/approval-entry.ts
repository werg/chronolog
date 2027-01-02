/** Entries in the approval window (docs/APPROVALS.md): what one says is read here, dated and signed here, and nothing else is signed. */
import { bytesToHex, hexToBytes, principalIdSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { alongMessage, copyBySealing, decodeEntry, decodeKernelCbor, draftOf, draftParts, entryId, entryRoot, readEntry, sealEntries, type EntryPart, type LogEntry } from '@chronolog/kernel'
import { sha1Hex } from '@chronolog/records'
import { NO_SEED, type ApprovalObject } from './approval.js'
import type { Shown, ShownWrite } from './approval-view.js'
import { NotShown, type ApprovalKind, type ObjectReader } from './approval-window.js'
import { programRef } from './program-bodies.js'
import { approvalPurpose } from './approval-ways.js'
import { namesProofs, signersWays } from './approval-signers.js'

export { approvalPurpose }
const MAX_NAME_BYTES = 1_024
/** How far the date of an entry may lie from this device's clock. */
export const MAX_APPROVAL_SKEW_MS = 5 * 60_000

export interface EntryAsked {
  readonly log: string
  readonly domain: string
  /** What it says, without its author and date. */
  readonly entry: Pick<LogEntry, 'commands' | 'says' | 'notes' | 'expects' | 'content' | 'vote'>
  readonly object: ObjectReader
  /** By this device's clock. */
  readonly now: number
}
/** What the window shows of one entry. `swaps`: it does nothing but put the first keys out and let the others in, so another entry that does no more than that is shown with it as one thing. `agreed`: runs once
 * somebody said yes to it. */
export type ReadWrite = ShownWrite & { readonly yes: string; readonly agreed?: () => void; readonly swaps?: { readonly out: readonly string[]; readonly in: readonly string[] } }
/** What this entry does, for whoever has to agree. Null: another reader's. Whatever it doesn't fully understand is `NotShown`. */
export type EntryReader = (asked: EntryAsked) => Promise<ReadWrite | null>

/** Whether `bytes` are what the hash names. */
export function objectHolds(what: ApprovalObject, bytes: Uint8Array): boolean {
  if ('git' in what) return sha1Hex(new Uint8Array([...utf8(`${what.git} ${bytes.length}\0`), ...bytes])) === what.sha
  if ('sha256' in what) return bytesToHex(sha256Sync(bytes)) === what.sha256
  if ('module' in what) return programRef(bytes) === what.module
  // Checked against what it commits to, by whoever answers
  if ('number' in what) return bytes.length === 32
  // Only the page's word, and shown as that
  if ('name' in what) return bytes.length <= MAX_NAME_BYTES
  if ('entry' in what) return readEntry(decodeEntry(bytes)).id === what.entry
  return bytesToHex(sha256Sync(bytes)) === what.program
}

const isId = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v)

const isDigest = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length === 32
/** The most writes one yes is for: more than that nobody looks through. */
const MAX_WRITES = 8
const unreadable = () => new NotShown('The page asks for something that can\'t be read.')

interface ReadEntry { readonly log: string; readonly creator: string; readonly domain: string; readonly entry: LogEntry; readonly shown: ReadWrite }

/** Whether it counts only once, however often it is asked for (`EntryRequest.ends`). */
const once = ({ request }: LogEntry): (readonly [string, string])[] =>
  request?.ends === undefined ? [] : [['Counts once', request.ends === null ? 'whenever it is asked for again' : `if it is asked for again until ${new Date(request.ends).toISOString()}`]]

/** What a page asks for, as it would stand in the log. `dated`: another key approved it already, so it says who, when and for which page. */
async function readAsked(readers: readonly EntryReader[], of: unknown, object: ObjectReader, now: number, dated?: { readonly origin: string }): Promise<ReadEntry> {
  const { log, creator, domain, parts, by = NO_SEED, at = 0, seed = NO_SEED } = (of ?? {}) as Record<string, unknown>
  if (!isId(log) || !isId(creator) || typeof domain !== 'string' || !(parts instanceof Uint8Array) || !isDigest(by) || !isDigest(seed) || !Number.isSafeInteger(at)) throw unreadable()
  // Decoded here, so nothing the page still holds can change it. Whose it is and when comes later where nobody approved it yet: neither says what it does
  const entry = readEntry({ head: { log: hexToBytes(log), domain, by: Uint8Array.from(by), at: at as number }, seed: Uint8Array.from(seed), parts: decodeKernelCbor(Uint8Array.from(parts)) as EntryPart[] })
  const { commands, says, notes, expects, content, vote } = entry
  // A write for other logs too, one of another log, or with more than one key beside its author's
  if (entry.wrong !== null || entry.approved !== (dated !== undefined) || (dated !== undefined && entry.askedFrom !== dated.origin) || entry.family !== null || entry.takes !== null || entry.along.length > 1 || entry.shown.length > 0 || notes.length > 0) throw unreadable()
  // Who is the owner takes keys that this window makes itself: a page that names one here could name its own
  if (await namesProofs(entry.says, object)) throw new NotShown('This would change which passkeys and recovery codes count. Keys come in only where this window makes them, so nobody can be asked for it like this.')
  for (const reader of readers) {
    const shown = await reader({ log, domain, entry: { commands, says, notes, expects, content, vote }, object, now })
    if (shown !== null) return { log, creator, domain, entry, shown: { ...shown, facts: [...shown.facts, ...once(entry), ...entry.along.map(key => ['Signs along', bytesToHex(key)] as const), ...entry.signers.map(key => ['Holds a signature of', bytesToHex(key)] as const), ['Log', log]] } }
  }
  throw new NotShown('This window can\'t show what that would do, so it can\'t be approved here.')
}

/** A vote that locks some devices out, and the step that takes the same ones off the lists, are one thing to whoever says yes. */
function asOne([a, b, ...more]: readonly ReadWrite[]): readonly ReadWrite[] {
  const does = a?.swaps, also = b?.swaps
  if (a === undefined || b === undefined || does === undefined || also === undefined || more.length > 0 || !also.out.every(key => does.out.includes(key)) || !also.in.every(key => does.in.includes(key))) return [a, b, ...more].filter(w => w !== undefined)
  return [{ ...a, facts: [...a.facts, ...b.facts.filter(([name, value]) => !a.facts.some(f => f[0] === name && f[1] === value))] }]
}

/** All that one yes is for. */
async function readTogether(readers: readonly EntryReader[], of: unknown, object: ObjectReader, now: number, dated?: { readonly origin: string }): Promise<Pick<ReadEntry, 'log' | 'creator'> & { readonly writes: readonly ReadEntry[]; readonly shown: Shown }> {
  if (!Array.isArray(of) || of.length === 0 || of.length > MAX_WRITES) throw unreadable()
  const writes = await Promise.all(of.map(one => readAsked(readers, one, object, now, dated))), [{ log, creator }] = writes as [ReadEntry]
  if (writes.some(w => w.log !== log || w.creator !== creator)) throw new NotShown('The page asks for several logs at once. Each is approved by itself.')
  const shown = asOne(writes.map(w => w.shown))
  return { writes, log, creator, shown: { writes: shown, yes: shown.length === 1 ? shown[0]!.yes : `Approve all ${shown.length}` } }
}

/** Writes of one log that `readers` can show. */
export function entryKind(readers: readonly EntryReader[], now: () => number = Date.now): ApprovalKind {
  return {
    kind: 'entry',
    async show({ origin, of, object }) {
      const { writes, log, creator, shown } = await readTogether(readers, of, object, now())
      return {
        shown,
        async yes(secret) {
          for (const { shown } of writes) shown.agreed?.()
          const seed = await secret.derive(approvalPurpose(creator)), publicKey = mldsa65PublicKeyFromSeedSync(seed), by = principalIdSync(publicKey), left = new Set(writes)
          return {
            answer: publicKey,
            then: {
              times: writes.length, end() { seed.fill(0) },
              answer(message) {
                const { which, at, seed: salt, sealing } = message as Record<string, unknown>, write = writes[which as number]
                if (write === undefined || !left.delete(write) || !Number.isSafeInteger(at) || !isDigest(salt) || (sealing !== null && !isDigest(sealing))) throw new NotShown('The page went on in a way this window doesn\'t know. Nothing more was signed.')
                // An entry of another day would count where nobody expects it
                if (Math.abs((at as number) - now()) > MAX_APPROVAL_SKEW_MS) throw new NotShown('The page dates this at another time than now. Check the clock of this device. Nothing more was signed.')
                const id = entryId({ log: hexToBytes(log), domain: write.domain, by, at: at as number }, entryRoot(salt, draftParts({ ...draftOf(write.entry), approved: { from: origin } }, salt)))
                return sealEntries([sealing === null ? id : copyBySealing(id, sealing)], seed)[0]!
              },
            },
          }
        },
      }
    },
    ways: signersWays,
  }
}

/**
 * An entry that another key of the person approved, in another window (`AskedFirst.need`). This one shows it from what is signed as well, and signs along: so
 * neither window gets anything into the log that the other didn't show.
 */
export function alsoKind(readers: readonly EntryReader[], now: () => number = Date.now): ApprovalKind {
  return {
    kind: 'also',
    async show({ origin, of, object }) {
      const { writes, creator, shown } = await readTogether(readers, of, object, now(), { origin })
      if (writes.some(({ entry }) => Math.abs(entry.head.at! - now()) > MAX_APPROVAL_SKEW_MS)) throw new NotShown('The first approval is too long ago. Ask for both again.')
      return {
        shown: { ...shown, writes: shown.writes.map(w => ({ ...w, facts: [...w.facts, ['Approved already by', [...new Set(writes.map(({ entry }) => entry.by))].join('\n')]] })) },
        async yes(secret) {
          const seed = await secret.derive(approvalPurpose(creator)), key = bytesToHex(principalIdSync(mldsa65PublicKeyFromSeedSync(seed)))
          try {
            if (!writes.every(({ entry }) => entry.along.some(id => bytesToHex(id) === key))) throw new NotShown('The page expects another passkey than this one. Nothing was signed.')
            return { answer: writes.map(({ entry }) => signMLDSA65Sync(seed, alongMessage(hexToBytes(entry.id)))) }
          } finally { seed.fill(0) }
        },
      }
    },
  }
}

/** The key that approves in a log, for a page that wants to name it there. Public, so a yes gives nothing away; what it may do, the log says. */
export const keyKind: ApprovalKind = {
  kind: 'key',
  async show({ of }) {
    const { creator } = (of ?? {}) as { creator?: unknown }
    if (!isId(creator)) throw unreadable()
    return {
      shown: {
        writes: [{
          title: 'Use your passkey to approve changes there?',
          facts: [['Log begun by', creator]],
          warnings: ['After this, the page can ask you here about changes that it can\'t make by itself. Nothing changes until you approve something.'],
        }],
        yes: 'Use my passkey', makes: true,
      },
      async yes(secret) {
        const seed = await secret.derive(approvalPurpose(creator))
        try { return { answer: mldsa65PublicKeyFromSeedSync(seed) } } finally { seed.fill(0) }
      },
    }
  },
}

