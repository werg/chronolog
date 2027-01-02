/**
 * What somebody asks a drawn group to withstand, so that nobody learns how much they wanted (docs/PRIVATE_COMPUTE.md §12.8). What a request withstands can't be hidden: it stands in the log, it shows in how many compute, and the seats couldn't
 * compute without it. What can be is that it says nothing of the asker: a domain offers one tolerance or a few, and everybody takes the first that is enough for them.
 *
 *   const config = await session.query(topic, { name: 'groups/config/1', ask: encodeCanonicalCbor(null) })
 *   const asking = askingFor(config, { colluders: 5, dropouts: 1, redos: 1, risk5 })
 *   if (asking === null) …                                                        // this domain has nothing for them. Nobody heard that they looked
 *   group: { drawn: { n: asking.n, c: asking.c, d: asking.d, class, when } }, redos: asking.redos
 *
 * **All that a person insists on has to be settled here, before they ask.** A request that the program refuses stands in the log with what they wanted in it. And whoever asks, sees the group, and then doesn't deal to it shows that its risk, which
 * everybody can work out, was too much for them.
 */
import { CanonicalError, type CborValue, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { type Offer, offerFor, shapeOf } from '../modes.js'
import { SplitFormatError } from './form.js'

/** So many may work together and read nothing, so many may be away, and the greatest chance that the group can read if 5% of all who stand are dishonest, in parts of 2^95. `redos` counts only where a domain has no offers. */
export interface Wanted extends Offer { readonly risk5: bigint }
/** `offers`: how many tolerances there are in this domain. With 1 a request says nothing of what its asker wanted but that this was enough. With more it says between which two that lay. With 0 it says just what they wanted. */
export interface Asking { readonly n: number; readonly c: number; readonly d: number; readonly redos: number; readonly offers: number }

interface Terms { readonly c: bigint; readonly providers: bigint; readonly risk5: bigint; readonly offers: readonly Offer[] }
const isList = (value: CborValue | undefined): value is readonly CborValue[] => Array.isArray(value)
const isCount = (value: CborValue | undefined): value is bigint => typeof value === 'bigint' && value >= 0n

/** Of the config of the program `groups`. */
function termsOf(config: Uint8Array): Terms {
  const bad = (options?: ErrorOptions) => new SplitFormatError('unreadable', 'no config of the program groups', options)
  let list: CborValue
  try { list = decodeCanonicalCbor(config, DEFAULT_DECODE_LIMITS) } catch (error) {
    if (error instanceof CanonicalError) throw bad({ cause: error })
    throw error
  }
  if (!isList(list) || list.length !== 7) throw bad()
  const minimum = list[3], offers = list[6]
  if (!isList(minimum) || minimum.length !== 4 || !isList(offers)) throw bad()
  const [c, , providers, risk] = minimum
  if (!isCount(c) || !isCount(providers) || !(risk instanceof Uint8Array) || risk.length !== 16) throw bad()
  return {
    c, providers, risk5: risk.reduce((sum, byte) => sum << 8n | BigInt(byte), 0n),
    offers: offers.map(offer => {
      if (!isList(offer) || offer.length !== 3 || !offer.every(isCount)) throw bad()
      const [colluders, dropouts, redos] = (offer).map(Number) as [number, number, number]
      return { colluders, dropouts, redos }
    }),
  }
}

/** What to ask for in the domain with this config, as the log has it in its final state. Null: it has nothing that would do, and then nothing is to be written. */
export function askingFor(config: Uint8Array, wanted: Wanted): Asking | null {
  const { c, providers, risk5, offers } = termsOf(config)
  // No group is drawn there that has more risk than this. A domain that allows more doesn't promise enough, whatever group would come out
  if (risk5 > wanted.risk5) return null
  const taken = offers.length === 0 ? wanted : offerFor(offers, wanted), shape = taken === null ? null : shapeOf(taken)
  if (taken === null || shape === null || shape.providers === null || BigInt(shape.c) < c || BigInt(shape.providers) < providers) return null
  return { n: shape.n, c: shape.c, d: shape.d, redos: taken.redos, offers: offers.length }
}
