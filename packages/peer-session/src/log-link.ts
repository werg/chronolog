/**
 * The post-quantum link layer of a page log's peer links (`LINK_SUITE`).
 *
 * WebRTC's own DTLS handshake is classical (ECDHE, ECDSA certificates), and a TURN server sees its
 * ciphertext. Every link therefore runs its own post-quantum key exchange inside the rendezvous
 * (`log-rtc.ts`): the offerer's ML-DSA-65-signed offer carries a fresh ML-KEM-768 encapsulation
 * key, the answerer's signed answer carries the ciphertext encapsulated to it, and both derive one
 * link secret from the shared secret and a transcript that binds the log, both devices' keys,
 * both signal sessions, both attempt nonces, both SDPs (and with them the DTLS fingerprints) and
 * the KEM messages. Only the two signers can derive it: an impersonator of the offerer cannot
 * decapsulate, and one of the answerer cannot sign the answer that names the ciphertext.
 *
 * Every data-channel frame of the link is then an AES-256-GCM record under a key of its own
 * direction and lane, exported from the link secret (`link-records.ts`).
 */
import { encodeCanonicalCbor, hexToBytes, perfCount, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES, generateMlKemKeyPair, hkdfSha256, mlkemDecapsulate, mlkemEncapsulate } from '@chronolog/crypto'
import {
  LINK_KEY_BYTES,
  LINK_RECORD_OVERHEAD,
  LINK_REKEY_BYTES,
  LINK_REKEY_RECORDS,
  LINK_REPLAY_WINDOW,
  LINK_SUITE,
  LinkError,
  LinkOpener,
  LinkSealer,
  createMediaFrameCipher,
  sealFrameLane,
  sealLiveLane,
  sealMedia,
  sealStreams,
  type LinkCipherOptions,
  type LinkLaneKeys,
  type LinkOrder,
  type MediaFrameCipher,
} from './link-records.js'

export {
  LINK_RECORD_OVERHEAD,
  LINK_REKEY_BYTES,
  LINK_REKEY_RECORDS,
  LINK_REPLAY_WINDOW,
  LINK_SUITE,
  LinkError,
  LinkOpener,
  LinkSealer,
  createMediaFrameCipher,
  sealFrameLane,
  sealLiveLane,
  sealMedia,
  sealStreams,
  type LinkCipherOptions,
  type LinkLaneKeys,
  type LinkOrder,
  type MediaFrameCipher,
}

export type LinkRole = 'offerer' | 'answerer'

/** One end of the link as the transcript names it. */
export interface LinkParty {
  /** The id of the device's key. */
  readonly key: PrincipalId
  /** Its signal session (32 hex). */
  readonly session: string
  /** Its rendezvous attempt's nonce (32 hex). */
  readonly nonce: string
}

/**
 * What the link runs over. WebRTC's SDPs name the DTLS channel beneath, so they are bound; a plain
 * byte stream (`log-link-stream.ts`) has no identity, and nothing is trusted to it.
 */
export type LinkCarrier = { readonly kind: 'rtc'; readonly offerSdp: string; readonly answerSdp: string } | { readonly kind: 'stream' }

export interface LinkTranscript {
  readonly logId: string
  readonly offerer: LinkParty
  readonly answerer: LinkParty
  readonly carrier: LinkCarrier
  /** The offerer's ML-KEM-768 encapsulation key. */
  readonly encapsulationKey: Uint8Array
  /** The answerer's ciphertext to it. */
  readonly ciphertext: Uint8Array
}

/** SHA-256 of the canonical transcript: what the link secret is bound to. */
export function linkTranscriptHash(t: LinkTranscript): Uint8Array {
  const party = (p: LinkParty) => [hexToBytes(p.key), hexToBytes(p.session), hexToBytes(p.nonce)]
  const carrier = t.carrier.kind === 'rtc' ? ['rtc', sha256Sync(utf8(t.carrier.offerSdp)), sha256Sync(utf8(t.carrier.answerSdp))] : ['stream']
  return sha256Sync(encodeCanonicalCbor([LINK_SUITE, t.logId, party(t.offerer), party(t.answerer), carrier, t.encapsulationKey, t.ciphertext]))
}

/** The established link secret of one end (`LinkKeys.lane` exports a lane's keys). */
export class LinkKeys {
  readonly role: LinkRole
  readonly transcript: Uint8Array
  #secret: Uint8Array | null

  constructor(role: LinkRole, sharedSecret: Uint8Array, transcript: Uint8Array) {
    this.role = role
    this.transcript = transcript
    this.#secret = hkdfSha256(sharedSecret, transcript, utf8(`${LINK_SUITE}/secret`), LINK_KEY_BYTES)
    sharedSecret.fill(0)
  }

  /** The keys of one lane (`facts`, `live`, `reliable`, `app`), for this end's direction and the peer's. */
  lane(name: string): LinkLaneKeys {
    if (this.#secret === null) throw new LinkError('LINK_CLOSED')
    const other: LinkRole = this.role === 'offerer' ? 'answerer' : 'offerer'
    return {
      send: hkdfSha256(this.#secret, new Uint8Array(0), utf8(`${LINK_SUITE}/${this.role}/${name}`), LINK_KEY_BYTES),
      receive: hkdfSha256(this.#secret, new Uint8Array(0), utf8(`${LINK_SUITE}/${other}/${name}`), LINK_KEY_BYTES),
    }
  }

  /** Erase the secret once every lane's keys are exported. */
  erase(): void {
    this.#secret?.fill(0)
    this.#secret = null
  }
}

/** The offerer's half of the exchange: its encapsulation key, and the decapsulation once the answer comes. */
export class LinkKemOffer {
  readonly encapsulationKey: Uint8Array
  #seed: Uint8Array | null

  constructor() {
    const pair = generateMlKemKeyPair()
    this.encapsulationKey = pair.publicKey
    this.#seed = pair.secretKey
    perfCount('link.kem.keygen')
  }

  /** Decapsulate the answer's ciphertext: the offerer's link keys. The seed is erased either way. */
  finish(transcript: Omit<LinkTranscript, 'encapsulationKey'>): LinkKeys {
    const seed = this.#seed
    this.#seed = null
    if (seed === null) throw new LinkError('LINK_KEM_USED')
    try {
      if (!(transcript.ciphertext instanceof Uint8Array) || transcript.ciphertext.length !== MLKEM_ENCAPSULATED_KEY_BYTES) throw new LinkError('LINK_KEM_INVALID')
      const shared = mlkemDecapsulate(seed, transcript.ciphertext)
      perfCount('link.kem.decapsulate')
      return new LinkKeys('offerer', shared, linkTranscriptHash({ ...transcript, encapsulationKey: this.encapsulationKey }))
    } finally { seed.fill(0) }
  }

  erase(): void {
    this.#seed?.fill(0)
    this.#seed = null
  }
}

/** The answerer's half: encapsulate to the offer's key, and the answerer's link keys. */
export function answerLinkKem(transcript: Omit<LinkTranscript, 'ciphertext'>): { readonly ciphertext: Uint8Array; readonly keys: LinkKeys } {
  if (!(transcript.encapsulationKey instanceof Uint8Array) || transcript.encapsulationKey.length !== MLKEM_PUBLIC_KEY_BYTES) throw new LinkError('LINK_KEM_INVALID')
  const { ciphertext, sharedSecret } = mlkemEncapsulate(transcript.encapsulationKey)
  perfCount('link.kem.encapsulate')
  return { ciphertext, keys: new LinkKeys('answerer', sharedSecret, linkTranscriptHash({ ...transcript, ciphertext })) }
}
