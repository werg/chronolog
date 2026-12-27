import { WEBRTC_LIMITS } from './channel.js'
import type { PeerDescription, PeerIceCandidate, RtcSignalMessage } from './types.js'

/* What peers tell each other to connect, checked. A page's tab holds this from the start, and the connections' own code once it serves them. */

export const MAX_ICE_CANDIDATE_BYTES = 2048

const utf8Bytes = (value: string): number => new TextEncoder().encode(value).length

export function validatePeerDescription(value: unknown, expectedType?: PeerDescription['type']): PeerDescription {
  if (typeof value !== 'object' || value === null || !('type' in value) || !('sdp' in value)) {
    throw new Error('WEBRTC_DESCRIPTION_INVALID')
  }
  const type = (value as { type: unknown }).type
  const sdp = (value as { sdp: unknown }).sdp
  if ((type !== 'offer' && type !== 'answer') || (expectedType !== undefined && type !== expectedType) ||
      typeof sdp !== 'string' || sdp.length < 1 || utf8Bytes(sdp) > WEBRTC_LIMITS.sdpBytes) {
    throw new Error('WEBRTC_DESCRIPTION_INVALID')
  }
  return { type, sdp }
}

export function validatePeerIceCandidate(value: unknown): PeerIceCandidate | null {
  if (value === null) return null
  if (typeof value !== 'object' || Array.isArray(value)) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const record = value as Record<string, unknown>
  if (typeof record.candidate !== 'string' || utf8Bytes(record.candidate) > MAX_ICE_CANDIDATE_BYTES) {
    throw new Error('WEBRTC_CANDIDATE_INVALID')
  }
  const sdpMid = record.sdpMid === undefined || record.sdpMid === null
    ? null
    : (typeof record.sdpMid === 'string' && record.sdpMid.length <= 128 ? record.sdpMid : undefined)
  if (sdpMid === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const sdpMLineIndex = record.sdpMLineIndex === undefined || record.sdpMLineIndex === null
    ? null
    : (typeof record.sdpMLineIndex === 'number' && Number.isSafeInteger(record.sdpMLineIndex) && record.sdpMLineIndex >= 0 && record.sdpMLineIndex <= 1024 ? record.sdpMLineIndex : undefined)
  if (sdpMLineIndex === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const usernameFragment = record.usernameFragment === undefined || record.usernameFragment === null
    ? null
    : (typeof record.usernameFragment === 'string' && record.usernameFragment.length <= 256 ? record.usernameFragment : undefined)
  if (usernameFragment === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  return {
    candidate: record.candidate,
    ...(sdpMid !== null ? { sdpMid } : {}),
    ...(sdpMLineIndex !== null ? { sdpMLineIndex } : {}),
    ...(usernameFragment !== null ? { usernameFragment } : {}),
  }
}

export function validateRtcSignalMessage(value: unknown): RtcSignalMessage {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('WEBRTC_SIGNAL_INVALID')
  const record = value as Record<string, unknown>
  if (record.kind === 'description') {
    return { kind: 'description', description: validatePeerDescription(record.description) }
  }
  if (record.kind === 'candidate') {
    return { kind: 'candidate', candidate: validatePeerIceCandidate(record.candidate) }
  }
  throw new Error('WEBRTC_SIGNAL_INVALID')
}

export function serializeIceCandidate(candidate: unknown): PeerIceCandidate | null {
  if (candidate === null || candidate === undefined) return null
  const raw = candidate as {
    candidate?: unknown; sdpMid?: unknown; sdpMLineIndex?: unknown; usernameFragment?: unknown
    toJSON?: () => Record<string, unknown>
  }
  const source = typeof raw.toJSON === 'function' ? raw.toJSON() : raw
  if (typeof source.candidate !== 'string') return null
  return validatePeerIceCandidate({
    candidate: source.candidate,
    sdpMid: source.sdpMid ?? null,
    sdpMLineIndex: source.sdpMLineIndex ?? null,
    usernameFragment: source.usernameFragment ?? null,
  })
}
