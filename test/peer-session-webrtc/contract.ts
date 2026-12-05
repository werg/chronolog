import {
  defineApplication, defineCommand, defineQuery,
  type MaterializedRevision, type ApplicationEvent, type SessionStatus, type SessionCasNode,
} from '@chronolog/peer-session'
import type { EphemeralSignal } from '@chronolog/signals'

export const RTC_MESSAGES_REDUCER = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state) ? state : [];
    const text = tx.payload.arguments;
    return { ok: true, state: items.concat([{ opId: tx.opId, text }]), events: [{ topic: 'message', payload: { text } }] };
  },
  query(state) { return { events: (state || []).map(item => ({ ...item, payload: { text: item.text } })), hasMore: false, cursor: '' }; },
};
`.trimStart()

export const definition = defineApplication({
  id: 'peer-session-rtc',
  version: '2',
  commands: {
    say: defineCommand({
      description: 'Post one message',
      input: { type: 'string', minLength: 1, maxLength: 2048 },
      topic: 'messages', command: 'say',
    }),
  },
  queries: {
    messages: defineQuery({
      description: 'Read the current materialized messages',
      input: { type: 'null' },
      topic: 'messages', query: 'messages',
    }),
  },
})

export interface Bootstrap {
  readonly logId: string
  readonly genesisBytes: Uint8Array
  readonly casNodes: readonly SessionCasNode[]
  readonly epoch: number
  readonly epochKey: string
}

export interface BrowserState {
  readonly publicKey: string
  readonly storageId: string
  readonly workerOwnsSession: boolean
  readonly revision: MaterializedRevision
  readonly events: readonly ApplicationEvent[]
  readonly signals: readonly EphemeralSignal[]
  readonly status: SessionStatus
}
