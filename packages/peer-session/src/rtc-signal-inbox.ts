import { perfCount } from '@chronolog/canonical'
import type { RtcSignalMessage } from '@chronolog/transport-webrtc'

/** In-band WebRTC signals held per peer link until the peer's membership is verified. */
export const RTC_EARLY_SIGNAL_LIMIT = 64
/** How long an early signal waits for membership verification before it is dropped. */
export const RTC_EARLY_SIGNAL_TTL_MS = 10_000

export interface RtcSignalInboxDiagnostics {
  /** Signals handed to the WebRTC layer. */
  readonly delivered: number
  /** Signals currently held until membership verification completes. */
  readonly held: number
  /** Early signals dropped because they waited longer than `RTC_EARLY_SIGNAL_TTL_MS`. */
  readonly droppedExpired: number
  /** Early signals dropped (oldest first) because more than `RTC_EARLY_SIGNAL_LIMIT` were held. */
  readonly droppedOverflow: number
  /** Signals dropped because the peer is not (or no longer) a reader, or the link closed. */
  readonly droppedForbidden: number
}

/**
 * Per-link inbox for in-band `rtc` signals. A peer may start renegotiating as soon as the secure
 * channel is up, before this side has verified it as a member; those signals are held (bounded,
 * short TTL) and delivered in arrival order once `open()` is called, never silently discarded.
 */
export class RtcSignalInbox {
  readonly #deliver: (message: RtcSignalMessage) => void
  readonly #allowed: () => boolean
  readonly #limit: number
  readonly #ttlMs: number
  #held: { readonly message: RtcSignalMessage; readonly at: number }[] = []
  #timer: ReturnType<typeof setTimeout> | undefined
  #state: 'holding' | 'open' | 'closed' = 'holding'
  #delivered = 0
  #droppedExpired = 0
  #droppedOverflow = 0
  #droppedForbidden = 0

  constructor(options: {
    readonly deliver: (message: RtcSignalMessage) => void
    /** Checked on every delivery once open: the peer (and this device) may still read. */
    readonly allowed: () => boolean
    readonly limit?: number
    readonly ttlMs?: number
  }) {
    this.#deliver = options.deliver
    this.#allowed = options.allowed
    this.#limit = options.limit ?? RTC_EARLY_SIGNAL_LIMIT
    this.#ttlMs = options.ttlMs ?? RTC_EARLY_SIGNAL_TTL_MS
  }

  get diagnostics(): RtcSignalInboxDiagnostics {
    return {
      delivered: this.#delivered,
      held: this.#held.length,
      droppedExpired: this.#droppedExpired,
      droppedOverflow: this.#droppedOverflow,
      droppedForbidden: this.#droppedForbidden,
    }
  }

  /** Accepts one incoming signal: delivered now when open, otherwise held. Never throws. */
  push(message: RtcSignalMessage): void {
    if (this.#state === 'closed') { this.#dropForbidden(1); return }
    if (this.#state === 'open') { this.#send(message); return }
    this.#expire()
    while (this.#held.length >= this.#limit) {
      this.#held.shift()
      this.#droppedOverflow++
      perfCount('wire.rtc.early.dropped.overflow')
    }
    this.#held.push({ message, at: Date.now() })
    perfCount('wire.rtc.early.held')
    this.#arm()
  }

  /** Membership verified: deliver the held signals that are still fresh, in arrival order. */
  open(): void {
    if (this.#state !== 'holding') return
    this.#state = 'open'
    this.#expire()
    this.#disarm()
    const held = this.#held
    this.#held = []
    for (const { message } of held) this.#send(message)
  }

  /** The link is gone (or the peer failed verification): drop whatever is held. */
  close(): void {
    if (this.#state === 'closed') return
    this.#state = 'closed'
    this.#disarm()
    this.#dropForbidden(this.#held.length)
    this.#held = []
  }

  #send(message: RtcSignalMessage): void {
    if (!this.#allowed()) { this.#dropForbidden(1); return }
    this.#delivered++
    try { this.#deliver(message) } catch { /* The WebRTC layer reports its own errors. */ }
  }

  #dropForbidden(count: number): void {
    if (count === 0) return
    this.#droppedForbidden += count
    perfCount('wire.rtc.dropped.forbidden', count)
  }

  #expire(): void {
    const cutoff = Date.now() - this.#ttlMs
    let expired = 0
    while (expired < this.#held.length && this.#held[expired]!.at <= cutoff) expired++
    if (expired === 0) return
    this.#held.splice(0, expired)
    this.#droppedExpired += expired
    perfCount('wire.rtc.early.dropped.expired', expired)
  }

  #arm(): void {
    if (this.#timer !== undefined || this.#held.length === 0) return
    const due = Math.max(0, this.#held[0]!.at + this.#ttlMs - Date.now())
    this.#timer = setTimeout(() => {
      this.#timer = undefined
      this.#expire()
      this.#arm()
    }, due)
    if (typeof this.#timer === 'object' && 'unref' in this.#timer) (this.#timer as { unref(): void }).unref()
  }

  #disarm(): void {
    if (this.#timer !== undefined) { clearTimeout(this.#timer); this.#timer = undefined }
  }
}
