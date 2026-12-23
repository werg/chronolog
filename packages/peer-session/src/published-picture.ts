/**
 * Pictures beside a log's checkpoints: made from the checkpoint's state by those who sign its root, and named in the same
 * vote. Their bytes are content of the log, sealed like the domain.
 */
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { RootAnswer } from '@chronolog/state-tree/path-check'
import { type BlobReference, contentRootOf } from './content-bytes.js'
import { PICTURE_FORMAT, PICTURE_MAX_BYTES, type Picture } from './picture.js'

export const PICTURE_MEDIA_TYPE = 'application/vnd.chronolog.picture+json'

/** The same answers are the same bytes, whoever writes them down. */
export const encodePicture = (picture: Picture): Uint8Array => utf8(canonicalJson(picture as unknown as JsonValue))

/**
 * The picture under `ref`, if it is the one that enough of the log's signers named with the root `signed` (`checkRoot`), and itself names
 * that log, domain and root. Whoever keeps or brings it can't make one up: to them it is one content among others.
 */
export async function signedPicture(
  { root, picture: named, asOf }: Pick<RootAnswer, 'root' | 'picture' | 'asOf'>, logId: string, domain: string,
  ref: BlobReference, read: (ref: BlobReference) => Promise<Uint8Array | null>,
): Promise<Picture | null> {
  if (named === null || contentRootOf(ref) !== bytesToHex(named)) return null
  const bytes = await read(ref)
  if (bytes === null || bytes.byteLength > PICTURE_MAX_BYTES) return null
  try {
    const picture = JSON.parse(new TextDecoder().decode(bytes)) as Picture
    return picture.format === PICTURE_FORMAT && picture.logId === logId && picture.domain === domain && picture.root === bytesToHex(root)
      && picture.throughMs !== null && picture.throughMs <= asOf.throughMs && Array.isArray(picture.answers) ? picture : null
  } catch { return null }
}
