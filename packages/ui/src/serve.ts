/**
 * The tab's way to the Guard Worker of a verified page.
 * Only the verified app & Guard calls go through (plus read-only session discovery):
 * no direct writing, no binding, no raw files, no member edits.
 */
import { LOG_OWNER_PROTOCOL, serveLogApplication, type LogApplicationSession, type LogOwnerPort } from '@chronolog/peer-session/log-service'
import type { provedApp } from './device.js'

export type Served = Awaited<ReturnType<ReturnType<typeof provedApp>>>
/** What a tab may ask of the session itself. */
const CALLS: readonly string[] = ['snapshot', 'presence.list', 'presence.members', 'presence.state', 'peers.list']

/** Until the answer is called. */
export function serveApp(session: LogApplicationSession, port: LogOwnerPort, served: Served): () => void {
  // All that is served is the Guard's own, so this can't fall behind it
  const calls = new Set([...CALLS, ...Object.keys(served.methods).map(name => `ext:${name}`)]), heard = new Map<(event: MessageEvent) => void, (event: MessageEvent) => void>()
  const only: LogOwnerPort = {
    postMessage: (message, transfer) => port.postMessage(message, transfer),
    addEventListener(type, listener) {
      const hear = (event: MessageEvent): void => {
        const { id, method } = (event.data ?? {}) as { readonly id?: unknown; readonly method?: unknown }
        if (typeof method !== 'string' || calls.has(method)) return listener(event)
        port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id, ok: false, code: 'LOG_OWNER_METHOD_REFUSED', message: `${method} is not available here: only the Guard writes` })
      }
      heard.set(listener, hear); port.addEventListener(type, hear)
    },
    removeEventListener(type, listener) { const hear = heard.get(listener); if (hear) { heard.delete(listener); port.removeEventListener(type, hear) } },
    start: () => port.start?.(),
  }
  return serveLogApplication(session, only, { access: 'write', extensions: served })
}
