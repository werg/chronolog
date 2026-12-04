/** Portable PQ interoperability workload. All seeds here are public test fixtures. */
import { bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  DOMAINS, destroySigningPrivateKey, importSigningPrivateKey, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
  signDomain, signingPublicKey, verifyDomain,
} from '@chronolog/protocol'
import { generateMlKemKeyPair, hpkeOpenBase, hpkeSealBase, MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'

export type Platform = 'node' | 'chromium' | 'workerd'
interface Box { readonly encapsulatedKey: string; readonly ciphertext: string }
export interface PlatformFixture {
  readonly format: 'chronolog-pq-platform-fixture/v1'
  readonly message: string
  readonly nodeSigningPublicKey: string
  readonly nodeSignature: string
  readonly nodeRecipientPublicKey: string
  readonly platformSigningPublicKey: string
  readonly platformRecipientPublicKey: string
  readonly toPlatform: Box
}
export interface PlatformResponse {
  readonly platform: Platform
  readonly signingPublicKey: string
  readonly signature: string
  readonly toNode: Box
}

export const PLATFORM_CHECKS = [
  'node-signature-verified', 'platform-signature-verified-by-node',
  'wrong-signature-purpose-rejected', 'mutated-signature-rejected', 'wrong-signing-key-rejected',
  'node-mlkem-box-opened', 'platform-mlkem-box-opened-by-node',
  'wrong-mlkem-recipient-rejected', 'mlkem-recipient-key-pair-binding',
  'mutated-encapsulation-rejected', 'mutated-ciphertext-rejected', 'wrong-info-rejected', 'wrong-aad-rejected',
] as const

const seed = (first: number, length = 32): Uint8Array => Uint8Array.from({ length }, (_, i) => (first + i) % 256)
const NODE_SIGNING_SEED = 1, PLATFORM_SIGNING_SEED = 41, NODE_WRAP_SEED = 81, PLATFORM_WRAP_SEED = 121, WRONG_WRAP_SEED = 161
const INFO = utf8('chronolog/post-quantum-platforms/v1/info')
const AAD = utf8('chronolog/post-quantum-platforms/v1/aad')
const check = (condition: boolean, name: string): void => { if (!condition) throw new Error(`PQ_PLATFORM_FAILED:${name}`) }
const encodeBox = (box: { readonly encapsulatedKey: Uint8Array; readonly ciphertext: Uint8Array }): Box => ({ encapsulatedKey: bytesToHex(box.encapsulatedKey), ciphertext: bytesToHex(box.ciphertext) })
const mutate = (bytes: Uint8Array): Uint8Array => { const changed = bytes.slice(); changed[Math.floor(changed.length / 2)]! ^= 1; return changed }
const responseMessage = (platform: Platform, message: Uint8Array): Uint8Array => concatBytes(utf8(`chronolog/post-quantum-platforms/response/${platform}\0`), message)
async function mustReject(name: string, operation: () => Promise<unknown>): Promise<void> {
  try { await operation() } catch { return }
  throw new Error(`PQ_PLATFORM_ACCEPTED_INVALID:${name}`)
}

/** Generated once by Node; the exact same public fixture is supplied to both foreign runtimes. */
export async function createPlatformFixture(): Promise<PlatformFixture> {
  const nodeSigner = await importSigningPrivateKey(seed(NODE_SIGNING_SEED))
  const platformSigner = await importSigningPrivateKey(seed(PLATFORM_SIGNING_SEED))
  const nodeWrap = generateMlKemKeyPair(seed(NODE_WRAP_SEED, 64)), platformWrap = generateMlKemKeyPair(seed(PLATFORM_WRAP_SEED, 64))
  const message = utf8('ML-DSA-65 / ML-KEM-768 cross-runtime interoperability — \u0000 exact bytes')
  try {
    return {
      format: 'chronolog-pq-platform-fixture/v1', message: bytesToHex(message),
      nodeSigningPublicKey: bytesToHex(signingPublicKey(nodeSigner)),
      nodeSignature: bytesToHex(await signDomain(DOMAINS.transaction, message, nodeSigner)),
      nodeRecipientPublicKey: bytesToHex(nodeWrap.publicKey),
      platformSigningPublicKey: bytesToHex(signingPublicKey(platformSigner)),
      platformRecipientPublicKey: bytesToHex(platformWrap.publicKey),
      toPlatform: encodeBox(await hpkeSealBase(platformWrap.publicKey, message, INFO, AAD)),
    }
  } finally {
    destroySigningPrivateKey(nodeSigner); destroySigningPrivateKey(platformSigner)
    nodeWrap.secretKey.fill(0); platformWrap.secretKey.fill(0)
  }
}

async function verifyBox(box: Box, privateKey: Uint8Array, publicKey: Uint8Array, message: Uint8Array): Promise<void> {
  const enc = hexToBytes(box.encapsulatedKey), ciphertext = hexToBytes(box.ciphertext)
  check(publicKey.length === MLKEM_PUBLIC_KEY_BYTES && enc.length === MLKEM_ENCAPSULATED_KEY_BYTES, 'mlkem-shape')
  const open = (secret = privateKey, recipient = publicKey, encapsulation = enc, encrypted = ciphertext, info = INFO, aad = AAD) => hpkeOpenBase(secret, recipient, encapsulation, encrypted, info, aad)
  check(bytesToHex(await open()) === bytesToHex(message), 'mlkem-open')
  const wrong = generateMlKemKeyPair(seed(WRONG_WRAP_SEED, 64))
  try {
    await mustReject('mlkem-wrong-recipient', () => open(wrong.secretKey, wrong.publicKey))
    await mustReject('mlkem-public-private-mismatch', () => open(privateKey, wrong.publicKey))
    await mustReject('mlkem-mutated-encapsulation', () => open(privateKey, publicKey, mutate(enc)))
    await mustReject('mlkem-mutated-ciphertext', () => open(privateKey, publicKey, enc, mutate(ciphertext)))
    await mustReject('mlkem-wrong-info', () => open(privateKey, publicKey, enc, ciphertext, mutate(INFO)))
    await mustReject('mlkem-wrong-aad', () => open(privateKey, publicKey, enc, ciphertext, INFO, mutate(AAD)))
  } finally { wrong.secretKey.fill(0) }
}

async function verifySignature(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<void> {
  check(publicKey.length === MLDSA65_PUBLIC_KEY_BYTES && signature.length === MLDSA65_SIGNATURE_BYTES, 'signature-shape')
  check(await verifyDomain(DOMAINS.transaction, message, signature, publicKey), 'signature-verify')
  check(!await verifyDomain(DOMAINS.snapshotBundle, message, signature, publicKey), 'signature-purpose')
  check(!await verifyDomain(DOMAINS.transaction, message, mutate(signature), publicKey), 'signature-mutation')
  check(!await verifyDomain(DOMAINS.transaction, message, signature, mutate(publicKey)), 'signature-key-binding')
}

/** Runs unchanged in Node, a real Chromium page, and workerd's request context. */
export async function runPlatformProbe(fixture: PlatformFixture, platform: Platform): Promise<PlatformResponse> {
  check(fixture.format === 'chronolog-pq-platform-fixture/v1', 'fixture-format')
  const message = hexToBytes(fixture.message), platformSigner = await importSigningPrivateKey(seed(PLATFORM_SIGNING_SEED))
  const platformWrap = generateMlKemKeyPair(seed(PLATFORM_WRAP_SEED, 64))
  try {
    check(bytesToHex(signingPublicKey(platformSigner)) === fixture.platformSigningPublicKey, 'signing-key-derivation')
    check(bytesToHex(platformWrap.publicKey) === fixture.platformRecipientPublicKey, 'mlkem-key-derivation')
    await verifySignature(hexToBytes(fixture.nodeSigningPublicKey), message, hexToBytes(fixture.nodeSignature))
    await verifyBox(fixture.toPlatform, platformWrap.secretKey, platformWrap.publicKey, message)
    const reply = responseMessage(platform, message)
    return { platform, signingPublicKey: fixture.platformSigningPublicKey,
      signature: bytesToHex(await signDomain(DOMAINS.transaction, reply, platformSigner)),
      toNode: encodeBox(await hpkeSealBase(hexToBytes(fixture.nodeRecipientPublicKey), reply, INFO, AAD)) }
  } finally { destroySigningPrivateKey(platformSigner); platformWrap.secretKey.fill(0) }
}

/** The original Node authenticates each runtime's returned signature and box. */
export async function verifyPlatformResponse(fixture: PlatformFixture, platform: Platform, response: PlatformResponse): Promise<void> {
  check(response.platform === platform && response.signingPublicKey === fixture.platformSigningPublicKey, 'response-platform')
  const message = responseMessage(platform, hexToBytes(fixture.message)), nodeWrap = generateMlKemKeyPair(seed(NODE_WRAP_SEED, 64))
  try {
    await verifySignature(hexToBytes(fixture.platformSigningPublicKey), message, hexToBytes(response.signature))
    await verifyBox(response.toNode, nodeWrap.secretKey, nodeWrap.publicKey, message)
  } finally { nodeWrap.secretKey.fill(0) }
}
