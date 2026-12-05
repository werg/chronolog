import { NativeProtocolProcess, type NativeProtocolCallbacks } from './native-protocol-process.js'
import { nativeProtocolArtifact } from './native-protocol.js'

export interface NativeRaftOutbound {
  readonly sequence: number
  readonly to: number
  readonly bytes: readonly number[]
}
export interface NativeRaftCommitted {
  readonly index: number
  readonly term: number
  readonly value: readonly number[]
}
export interface NativeRaftDurable {
  readonly revision: number
  readonly hard_state: readonly number[]
  readonly snapshot: readonly number[]
  readonly entries: readonly (readonly number[])[]
  readonly applied: number
  readonly outbound_sequence: number
  readonly outbox: readonly NativeRaftOutbound[]
}
export interface NativeRaftState {
  readonly durable: NativeRaftDurable
  readonly ready: boolean
  readonly leader: boolean
  readonly term: number
  readonly committed: number
}
export interface NativeRaftEffects {
  readonly outbound: readonly NativeRaftOutbound[]
  readonly execute: readonly NativeRaftCommitted[]
  readonly executeSnapshot: { readonly index: number; readonly term: number; readonly anchor: readonly number[] } | null
  readonly ready: boolean
  readonly term: number
  readonly committed: number
}
export const emptyNativeRaftState = (): NativeRaftDurable => ({ revision: 0, hard_state: [], snapshot: [], entries: [], applied: 0, outbound_sequence: 0, outbox: [] })
const natural = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const bytes = (value: unknown): value is readonly number[] => Array.isArray(value) && value.length <= 1024 * 1024 && value.every(n => natural(n) && n <= 255)
export function assertNativeRaftDurable(value: NativeRaftDurable): void {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 7 ||
      !natural(value.revision) || !natural(value.applied) || !natural(value.outbound_sequence) || !bytes(value.hard_state) || !bytes(value.snapshot) ||
      !Array.isArray(value.entries) || value.entries.length > 65_536 || !value.entries.every(bytes) ||
      !Array.isArray(value.outbox) || value.outbox.length > 4096) throw new Error('NATIVE_RAFT_STATE_INVALID')
  let previous = 0
  for (const intent of value.outbox as readonly NativeRaftOutbound[]) {
    if (intent === null || typeof intent !== 'object' || Object.keys(intent).length !== 3 || !natural(intent.sequence) ||
        intent.sequence <= previous || intent.sequence > value.outbound_sequence || !natural(intent.to) || intent.to === 0 || !bytes(intent.bytes)) throw new Error('NATIVE_RAFT_OUTBOX_INVALID')
    previous = intent.sequence
  }
}
export const nativeRaftProtocol = (binary: string) => nativeProtocolArtifact(binary, 'raft', 'raft-rs@0.7.0')

/** Typed Raft persistence adapter over the shared native protocol duplex boundary. */
export class NativeRaftProcess extends NativeProtocolProcess {
  constructor(path: string, persist: (expectedRevision: number, next: NativeRaftDurable) => Promise<void>, callbacks: Pick<NativeProtocolCallbacks, 'validateCheckpoint' | 'acceptCheckpoint'>, timeoutMs = 30_000) {
    super(path, { ...callbacks, persist: async request => {
      const value = request as { format?: string; expectedRevision?: number; next?: NativeRaftDurable }
      if (value?.format !== 'chronolog-raft-persistence/v1' || !natural(value.expectedRevision) || value.next === undefined) throw new Error('NATIVE_RAFT_PERSISTENCE_FORMAT')
      assertNativeRaftDurable(value.next)
      if (value.next.revision !== value.expectedRevision + 1) throw new Error('NATIVE_RAFT_PERSISTENCE_REVISION')
      await persist(value.expectedRevision, value.next)
      return { revision: value.next.revision, ok: true }
    } }, timeoutMs)
  }
}
