/**
 * Four digits that a device which only signed in and whoever confirms it show, for a person who has both in front of them (docs/AUTHORITY_MODEL.md §2.15).
 * A service can say of any key that it signed in as somebody. The digits (`short-number.ts`) say that the key which is confirmed is that of the device they look at.
 * They go over the log's signals, so both have to be there.
 */
import { bytesToHex, hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import type { LogSignals } from './log-signals.js'
import { NO_NUMBERS, NumberAsker, NumberAttempts, NumberError, type NumberAnswerer } from './short-number.js'

export { NO_NUMBERS, NumberAttempts }

/** What the digits are for (`NumberAttempts.topic`). */
export const deviceNumberTopic = (logId: string): string => `chronolog/device-number/${logId}`
const SIGNALS = 'device-number', WAITS_MS = 10_000, MAX_ASKED = 8
/** Whoever confirms says nothing of itself: the device hears whose signal it was. */
const NOTHING = new Uint8Array(0)

/** What whoever confirms gets from the device: first, with null, what it commits to, then, for the answer's value, what it opens with. */
export type DeviceNumberLink = (answer: Uint8Array | null) => Promise<Uint8Array>

/** The number that a person is comparing on this device (`now`), and where the approval window has begun to ask a device for its own (`asks`). */
export interface Comparing {
  now: { readonly device: PrincipalId; readonly attempt: NumberAnswerer } | null
  asks?: { readonly device: string; readonly link: DeviceNumberLink }
}

/** What the approval window gets of a device's number (`LogApplicationSession.approvalObject`). */
export async function numberObject({ id, signals }: { readonly id: string; readonly signals: Pick<LogSignals, 'send' | 'subscribe'> }, comparing: Comparing, { number, answer }: { readonly number: string; readonly answer?: string }): Promise<Uint8Array | null> {
  // Nobody compares a device with itself
  if (number === id) return null
  if (answer === undefined) comparing.asks = { device: principalOf(number), link: deviceNumberLink(signals, principalOf(number)) }
  return comparing.asks?.device === number ? comparing.asks.link(answer === undefined ? null : hexToBytes(answer)) : null
}

/** The digits on the side that confirms `device`. `attempts` is kept there, so that nobody gets a second guess. */
export async function deviceNumber(link: DeviceNumberLink, device: string, attempts: NumberAttempts): Promise<{ readonly number: string; readonly attempt: NumberAnswerer }> {
  const attempt = attempts.answer(NOTHING, { commitment: await link(null) })
  return { number: attempt.check({ says: hexToBytes(principalOf(device)), value: await link(attempt.answer.value) }).number, attempt }
}

type Said = { readonly n: string; readonly commits?: string; readonly answer?: string; readonly opens?: string }
const isHex = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v)
const readSaid = (v: unknown): Said | null => {
  const said = v as Record<string, unknown> | null
  return typeof said === 'object' && said !== null && isHex(said.n) && ['commits', 'answer', 'opens'].every(k => said[k] === undefined || isHex(said[k])) ? said as unknown as Said : null
}

/** One exchange with `device`, over the log's signals. */
export function deviceNumberLink(signals: Pick<LogSignals, 'send' | 'subscribe'>, device: PrincipalId): DeviceNumberLink {
  const n = bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
  return async answer => {
    const stop = new AbortController(), late = setTimeout(() => { stop.abort() }, WAITS_MS), heard = signals.subscribe({ topics: [SIGNALS], signal: stop.signal })[Symbol.asyncIterator]()
    try {
      // Heard from before it is asked: the first `next` subscribes
      let next = heard.next()
      await signals.send(SIGNALS, { n, ...(answer === null ? {} : { answer: bytesToHex(answer) }) }, { to: device })
      for (;;) {
        const got = await next
        if (got.done === true) throw new NumberError('NUMBER_AWAY', 'the other device doesn\'t answer: open the page there')
        const { value } = got, said = value.authorId === device ? readSaid(value.payload) : null, bytes = answer === null ? said?.commits : said?.opens
        if (said?.n === n && bytes !== undefined) return hexToBytes(bytes)
        next = heard.next()
      }
    } finally { clearTimeout(late); stop.abort() }
  }
}

/**
 * On the device that waits to be confirmed, while its page says so: each number to show, with the device that asked for it. Somebody else's may ask too:
 * a person compares it with one they have in front of them. `app`: a session, or a tab's connection to one.
 */
export async function* deviceNumbers(app: { readonly logId: string; readonly id: string; readonly signals: Pick<LogSignals, 'send' | 'subscribe'> }, options: { readonly signal?: AbortSignal } = {}): AsyncGenerator<{ readonly by: PrincipalId; readonly number: string }> {
  const me = principalOf(app.id), says = hexToBytes(me), asked = new Map<string, { readonly by: PrincipalId; readonly asker: NumberAsker }>()
  for await (const { authorId: by, payload } of app.signals.subscribe({ topics: [SIGNALS], ...options })) {
    const said = readSaid(payload)
    if (said === null || by === me || said.commits !== undefined || said.opens !== undefined) continue
    const open = asked.get(said.n)
    if (said.answer === undefined) {
      if (open !== undefined) continue
      const asker = new NumberAsker(deviceNumberTopic(app.logId), says)
      if (asked.size >= MAX_ASKED) asked.delete(asked.keys().next().value!)
      asked.set(said.n, { by, asker })
      await app.signals.send(SIGNALS, { n: said.n, commits: bytesToHex(asker.commitment) }, { to: by })
    } else if (open?.by === by) {
      let number: string, opens: Uint8Array
      try {
        const opened = open.asker.open({ commitment: open.asker.commitment, says: NOTHING, value: hexToBytes(said.answer) })
        ;({ number } = opened)
        opens = opened.opening.value
      } catch (error) { if (error instanceof NumberError) continue; throw error }
      await app.signals.send(SIGNALS, { n: said.n, opens: bytesToHex(opens) }, { to: by })
      yield { by, number }
    }
  }
}
