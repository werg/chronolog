import { concatBytes, utf8 } from '@chronolog/canonical'
import { bytesToHex, hexToBytes } from './bytes.js'
import { isSignatureHex, isSigningPublicKeyHex, signMLDSA65, verifyMLDSA65Sync, type SigningPrivateKey } from './primitives.js'
import { assertInterpretationRef, canonicalInterpretationBytes, interpretationCommitment } from './interpretation.js'

/** Authenticated protocol traffic is deliberately distinct from an execution certificate. */
export interface ProtocolMessage {
  readonly format: 'chronolog-protocol-message/v1'
  readonly configuration: string
  readonly epoch: string
  readonly sender: string
  readonly recipient: string
  /** Stable durable outbox position. Retransmission retains the same message and signature. */
  readonly sequence: number
  /** Bounded native engine payload, lowercase hexadecimal. */
  readonly body: string
}
export interface SignedProtocolMessage {
  readonly message: ProtocolMessage
  readonly signature: string
}
export interface ProtocolMessageContext {
  readonly configuration: string
  readonly epoch: string
  readonly recipient: string
  readonly members: readonly string[]
}
const MAX_MESSAGE_BYTES = 1024 * 1024

export function assertProtocolMessage(message: ProtocolMessage): void {
  const fields = ['format', 'configuration', 'epoch', 'sender', 'recipient', 'sequence', 'body']
  if (message === null || typeof message !== 'object' || Object.keys(message).length !== fields.length ||
      Object.keys(message).some(key => !fields.includes(key)) || message.format !== 'chronolog-protocol-message/v1') throw new Error('PROTOCOL_MESSAGE_FORMAT')
  assertInterpretationRef(message.configuration)
  assertInterpretationRef(message.epoch)
  if (!isSigningPublicKeyHex(message.sender) || !isSigningPublicKeyHex(message.recipient) ||
      !Number.isSafeInteger(message.sequence) || message.sequence < 1 || typeof message.body !== 'string' ||
      message.body.length === 0 || message.body.length > MAX_MESSAGE_BYTES * 2 || message.body.length % 2 !== 0 ||
      !/^[0-9a-f]+$/u.test(message.body)) throw new Error('PROTOCOL_MESSAGE_FIELDS')
}
export function protocolMessageId(message: ProtocolMessage): string {
  assertProtocolMessage(message)
  return interpretationCommitment('protocol-message', message)
}
function signingBytes(message: ProtocolMessage): Uint8Array {
  assertProtocolMessage(message)
  return concatBytes(utf8('chronolog/protocol-message/v1'), Uint8Array.of(0), canonicalInterpretationBytes(message))
}
/** Caller must persist the exact outbound intent before asking a key to sign it. */
export async function signProtocolMessage(message: ProtocolMessage, key: SigningPrivateKey): Promise<SignedProtocolMessage> {
  const snapshot = structuredClone(message)
  if (bytesToHex(key.publicKey()) !== snapshot.sender) throw new Error('PROTOCOL_MESSAGE_SIGNER')
  return { message: snapshot, signature: bytesToHex(await signMLDSA65(key, signingBytes(snapshot))) }
}
/** No transport envelope can be promoted to decision evidence. */
export function verifyProtocolMessage(value: SignedProtocolMessage, context: ProtocolMessageContext): boolean {
  try {
    if (value === null || typeof value !== 'object' || Object.keys(value).length !== 2 ||
        !Object.hasOwn(value, 'message') || !Object.hasOwn(value, 'signature') || !isSignatureHex(value.signature)) return false
    const message = value.message
    assertProtocolMessage(message)
    if (message.configuration !== context.configuration || message.epoch !== context.epoch ||
        message.recipient !== context.recipient || !context.members.includes(message.sender) ||
        !context.members.includes(message.recipient)) return false
    return verifyMLDSA65Sync(hexToBytes(message.sender), signingBytes(message), hexToBytes(value.signature))
  } catch { return false }
}
