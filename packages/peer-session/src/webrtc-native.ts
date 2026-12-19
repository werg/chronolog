import { createNativePeerConnection, type NativeRtcOptions } from '@chronolog/transport-webrtc/native'

import {
  connectLogPeer, createManualPeerOffer, acceptManualPeerOffer, completeManualPeerAnswer,
  type ConnectLogPeerOptions, type LogPeerConnection,
  type ManualPeerOfferOptions, type ManualPeerAnswerOptions, type PendingManualPeerOffer, type ManualPeerAnswer,
} from './log-rtc.js'
import type { LogApplicationSession } from './log-application.js'
export { createNativePeerConnection, createNativeAudioTrack, type NativeRtcOptions, type NativeAudioTrack } from '@chronolog/transport-webrtc/native'
export { completeManualPeerAnswer }

/** `connectLogPeer` over the Node RTC adapter: a direct connection to another member of a page log. */
export function connectNativeLogPeer(app: LogApplicationSession, options: Omit<ConnectLogPeerOptions, 'createPeerConnection'> & {
  readonly native?: NativeRtcOptions
}): Promise<LogPeerConnection> {
  const { native, ...rest } = options
  return connectLogPeer(app, { ...rest, createPeerConnection: configuration => createNativePeerConnection(configuration, native) })
}

/** Serverless out-of-band WebRTC offer over the Node RTC adapter (`clrtc1.…` token). */
export function createManualNativePeerOffer(app: LogApplicationSession, options: Omit<ManualPeerOfferOptions, 'createPeerConnection' | 'endpoint'> & {
  readonly native?: NativeRtcOptions
} = {}): Promise<PendingManualPeerOffer<LogPeerConnection>> {
  const { native, ...rest } = options
  return createManualPeerOffer(app, { ...rest, createPeerConnection: configuration => createNativePeerConnection(configuration, native) })
}

/** Accept a serverless out-of-band WebRTC offer over the Node RTC adapter (`clrtc1.…` token). */
export function acceptManualNativePeerOffer(app: LogApplicationSession, offerToken: string, options: Omit<ManualPeerAnswerOptions, 'createPeerConnection' | 'endpoint'> & {
  readonly native?: NativeRtcOptions
} = {}): Promise<ManualPeerAnswer<LogPeerConnection>> {
  const { native, ...rest } = options
  return acceptManualPeerOffer(app, offerToken, { ...rest, createPeerConnection: configuration => createNativePeerConnection(configuration, native) })
}
