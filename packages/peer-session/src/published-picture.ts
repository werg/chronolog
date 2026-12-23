/**
 * Pictures beside a log's checkpoints: made from the checkpoint's state by the device that publishes it, under its claim.
 * Their bytes are content of the log, sealed like the domain.
 */
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { verifyCheckpointClaim, type LogCheckpointClaim } from './log-signatures.js'
import { PICTURE_FORMAT, PICTURE_MAX_BYTES, type Picture } from './picture.js'

export const PICTURE_MEDIA_TYPE = 'application/vnd.chronolog.picture+json'

/** The same answers are the same bytes, whoever writes them down. */
export const encodePicture = (picture: Picture): Uint8Array => utf8(canonicalJson(picture as unknown as JsonValue))

/** The picture in `bytes` if it belongs to `claim`, and `claim` to the log. Whether the signer may speak for the domain, and that these are the bytes `claim.picture` names, is the caller's to check. */
export function checkedPicture(claim: LogCheckpointClaim, logId: string, bytes: Uint8Array): Picture | null {
  if (bytes.byteLength > PICTURE_MAX_BYTES || claim.logId !== logId || !verifyCheckpointClaim(claim)) return null
  try {
    const picture = JSON.parse(new TextDecoder().decode(bytes)) as Picture
    return picture.format === PICTURE_FORMAT && picture.logId === logId && picture.domain === claim.domain && picture.throughMs === claim.throughMs && Array.isArray(picture.answers) ? picture : null
  } catch { return null }
}
