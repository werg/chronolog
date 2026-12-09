import { createNativePeerConnection, type NativeRtcOptions } from '@chronolog/transport-webrtc/native'

import type { ApplicationPeerLink } from './network.js'
import type { ApplicationSession } from './session.js'
import { connectApplicationWebRtc, type WebRtcOptions, type WebRtcSession } from './webrtc.js'
import { connectLogPeer, type ConnectLogPeerOptions, type LogPeerConnection } from './log-rtc.js'
import type { LogApplicationSession } from './log-application.js'
export { createNativePeerConnection, createNativeAudioTrack, type NativeRtcOptions, type NativeAudioTrack } from '@chronolog/transport-webrtc/native'

/** Node RTC adapter included in the standard archive with its exact Werift dependency. */
export function connectNativeApplicationWebRtc(session: ApplicationSession, options: Omit<WebRtcOptions, 'createPeerConnection'> & {
  readonly peerIdentity?: string
  readonly native?: NativeRtcOptions
}): Promise<ApplicationPeerLink & { readonly rtc: WebRtcSession }> {
  return connectApplicationWebRtc(session, { ...options, createPeerConnection: configuration => createNativePeerConnection(configuration, options.native) })
}

/** `connectLogPeer` over the Node RTC adapter: a direct connection to another member of a page log. */
export function connectNativeLogPeer(app: LogApplicationSession, options: Omit<ConnectLogPeerOptions, 'createPeerConnection'> & {
  readonly native?: NativeRtcOptions
}): Promise<LogPeerConnection> {
  return connectLogPeer(app, { ...options, createPeerConnection: configuration => createNativePeerConnection(configuration, options.native) })
}
