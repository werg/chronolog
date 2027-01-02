/**
 * What goes between two seats: a head that says which run, attempt, round and piece a frame is of, and bytes sealed under the key of the two in that direction
 * (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.3, "Between seats"). A carrier reads the head and nothing else.
 */
import { concatBytes, equalBytes, throwHostFault } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync } from '@chronolog/crypto'
import { tag, viewOf } from './form.js'

/**
 * `hello` and `known` make the key and aren't sealed: after `hello` the sender still waits for an answer. `message` is the engine's, or the hash of an output. `ask` wants the receiver's message of a
 * round once more. `stop` says that the sender stopped, and no more. `behind` answers an `ask` in a drawn group: the sender itself still waits for somebody in an earlier round. That one's place stands in `piece`, since
 * nothing else of it may differ under one nonce.
 */
export type FrameKind = 'hello' | 'known' | 'message' | 'ask' | 'stop' | 'behind'
const KINDS: readonly FrameKind[] = ['hello', 'known', 'message', 'ask', 'stop', 'behind']

export interface FrameHead {
  readonly kind: FrameKind
  /** The request's id. */
  readonly request: Uint8Array
  readonly attempt: number
  /** Places in the group, from 0. */
  readonly from: number
  readonly to: number
  readonly round: number
  /** A message is cut into pieces that every carrier takes. */
  readonly piece: number
  readonly pieces: number
}

const MAGIC = Uint8Array.of(0x63, 0x73, 0x01)
const REQUEST_AT = MAGIC.length + 1
const ATTEMPT_AT = REQUEST_AT + 32
const FROM_AT = ATTEMPT_AT + 4
const ROUND_AT = FROM_AT + 2
const HEAD_BYTES = ROUND_AT + 12
/** Most bytes of a message in one frame. Together with its head and tag it fits in a message of a data channel. */
export const PIECE_BYTES = 48 * 1024

export function makeFrame(head: FrameHead, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(HEAD_BYTES + body.length), view = viewOf(out)
  out.set(MAGIC)
  out[MAGIC.length] = KINDS.indexOf(head.kind)
  out.set(head.request, REQUEST_AT)
  view.setUint32(ATTEMPT_AT, head.attempt)
  out[FROM_AT] = head.from
  out[FROM_AT + 1] = head.to
  view.setUint32(ROUND_AT, head.round)
  view.setUint32(ROUND_AT + 4, head.piece)
  view.setUint32(ROUND_AT + 8, head.pieces)
  out.set(body, HEAD_BYTES)
  return out
}
/** The head of a frame, or null for anything else. */
export function readHead(frame: Uint8Array): FrameHead | null {
  const kind = KINDS[frame[MAGIC.length] ?? KINDS.length]
  if (frame.length < HEAD_BYTES || !equalBytes(frame.subarray(0, MAGIC.length), MAGIC) || kind === undefined) return null
  const view = viewOf(frame)
  return {
    kind, request: frame.slice(REQUEST_AT, ATTEMPT_AT), attempt: view.getUint32(ATTEMPT_AT), from: frame[FROM_AT]!, to: frame[FROM_AT + 1]!,
    round: view.getUint32(ROUND_AT), piece: view.getUint32(ROUND_AT + 4), pieces: view.getUint32(ROUND_AT + 8),
  }
}
export const bodyOf = (frame: Uint8Array): Uint8Array => frame.subarray(HEAD_BYTES)

const bound = (context: Uint8Array, head: Uint8Array): Uint8Array => concatBytes(tag('chronolog-split-message/v1'), context, head)
/** Kind, round and piece. A key serves one attempt and one direction, and a seat never says two different things in one place (`step.ts`): so no nonce has two texts, and what is sent again is the same bytes. */
function nonceOf({ kind, round, piece }: FrameHead): Uint8Array {
  const out = new Uint8Array(12), view = viewOf(out)
  out[0] = KINDS.indexOf(kind)
  view.setUint32(4, round)
  view.setUint32(8, piece)
  return out
}
export function sealFrame(key: Uint8Array, context: Uint8Array, head: FrameHead, text: Uint8Array): Uint8Array {
  const plain = makeFrame(head, new Uint8Array(0))
  return concatBytes(plain, aes256GcmSealSync(key, nonceOf(head), bound(context, plain), text))
}
/** What the seat of `head.from` sealed, or null where it isn't that. `head` is `readHead(frame)`. */
export function openFrame(key: Uint8Array, context: Uint8Array, head: FrameHead, frame: Uint8Array): Uint8Array | null {
  try { return aes256GcmOpenSync(key, nonceOf(head), bound(context, frame.subarray(0, HEAD_BYTES)), bodyOf(frame)) } catch (error) {
    throwHostFault(error)
    return null
  }
}
