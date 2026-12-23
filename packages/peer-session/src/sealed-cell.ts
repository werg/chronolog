/**
 * A value of a topic that only the members of a circle can read (`circles.ts`): a cell in a row, a field
 * of a document. The rest of the row stays readable, and so is which circle the cell is for and how
 * long it is. It is sealed under the circle's key of one epoch, and to its place, so that a copy put
 * somewhere else does not open there.
 */
import { base64ToBytes, bytesToBase64, decodeUtf8, encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { SealedCell } from './circles.js'

const placeOf = (circle: string, place: readonly string[]): Uint8Array => encodeCanonicalCbor(['chronolog/cell', circle, [...place]])

export async function sealCell(circle: string, held: { readonly epoch: number; readonly key: Uint8Array }, value: JsonValue, place: readonly string[]): Promise<SealedCell> {
  const { nonce, ciphertext } = await encryptEpochPayload(held.key, BigInt(held.epoch), utf8(canonicalJson(value)), placeOf(circle, place))
  return { circle, epoch: held.epoch, nonce: bytesToBase64(nonce), sealed: bytesToBase64(ciphertext) }
}

/** What is in the cell; throws where it was changed or stood somewhere else. */
export async function openCell(cell: SealedCell, key: Uint8Array, place: readonly string[]): Promise<JsonValue> {
  const payload = { epoch: BigInt(cell.epoch), nonce: base64ToBytes(cell.nonce), ciphertext: base64ToBytes(cell.sealed) }
  return JSON.parse(decodeUtf8(await decryptEpochPayload(key, payload, placeOf(cell.circle, place)))) as JsonValue
}
