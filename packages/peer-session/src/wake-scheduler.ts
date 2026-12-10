import { compareCodePoints } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'

export interface ScheduledWake {
  readonly id: string
  readonly logId: string
  readonly topic: string
  readonly wakeAtMs: number
  readonly onWake: (nowMs: number) => void | Promise<void>
}

export interface MultiplexedWakeScheduler {
  schedule(entry: ScheduledWake): () => void
  cancel(id: string): boolean
  /** Deterministically fire all wakes with `wakeAtMs <= nowMs` in `(wakeAtMs, id)` order. */
  tick(nowMs?: number): Promise<number>
  start(): void
  stop(): void
  readonly pendingCount: number
}

/**
 * Single multiplexed timer across arbitrarily many logs and suspended process continuations.
 * Never leaks timers when idle: the underlying `setTimeout` is armed ONLY when entries exist
 * and is cleared immediately when the last entry fires or is cancelled.
 */
export function createWakeScheduler(options: { readonly now?: () => number } = {}): MultiplexedWakeScheduler {
  const now = options.now ?? Date.now
  const entries = new Map<string, ScheduledWake>()
  let timer: ReturnType<typeof setTimeout> | null = null
  let running = false

  const clearArm = (): void => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const rearm = (): void => {
    clearArm()
    if (!running || entries.size === 0) return
    let earliest = Infinity
    for (const e of entries.values()) {
      if (e.wakeAtMs < earliest) earliest = e.wakeAtMs
    }
    const delayMs = Math.max(0, earliest - now())
    timer = setTimeout(() => {
      timer = null
      void tick(now())
    }, delayMs)
  }

  const tick = async (currentMs: number = now()): Promise<number> => {
    const due = [...entries.values()]
      .filter(e => e.wakeAtMs <= currentMs)
      .sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    for (const e of due) entries.delete(e.id)
    for (const e of due) {
      await e.onWake(currentMs)
    }
    rearm()
    return due.length
  }

  return {
    schedule(entry) {
      entries.set(entry.id, entry)
      rearm()
      return () => {
        entries.delete(entry.id)
        rearm()
      }
    },
    cancel(id) {
      const removed = entries.delete(id)
      if (removed) rearm()
      return removed
    },
    tick,
    start() {
      running = true
      rearm()
    },
    stop() {
      running = false
      clearArm()
    },
    get pendingCount() {
      return entries.size
    },
  }
}

/** Minimal Cloudflare Durable Object `DurableObjectStorage` subset needed for single-alarm multiplexing. */
export interface CloudflareDoAlarmStorage {
  get<T = unknown>(key: string): Promise<T | undefined>
  put<T = unknown>(key: string, value: T): Promise<void>
  setAlarm(scheduledTime: number | Date): Promise<void>
  deleteAlarm(): Promise<void>
}

export type DurableAlarmKind = 'schedule' | 'hook'

export interface DurableAlarmEntry {
  readonly id: string
  readonly kind: DurableAlarmKind
  readonly logId: string
  readonly topic: string
  readonly wakeAtMs: number
  readonly payload?: JsonValue
}

export interface CloudflareDoAlarmScheduler {
  /** Persist a `$schedules` or `$hooks` alarm entry and re-arm the DO's single alarm slot to the earliest pending deadline. */
  schedule(entry: DurableAlarmEntry): Promise<void>
  /** Remove a pending alarm entry and re-arm (or delete) the DO's single alarm slot. */
  cancel(id: string): Promise<boolean>
  /** Inspect all persisted pending alarms sorted deterministically by `(wakeAtMs, id)`. */
  list(): Promise<readonly DurableAlarmEntry[]>
  /** Invoke from the Durable Object's `alarm()` method: fires every due entry in `(wakeAtMs, id)` order and re-arms the next earliest entry. */
  onAlarm(
    dispatch: (entry: DurableAlarmEntry, nowMs: number) => void | Promise<void>,
    nowMs?: number,
  ): Promise<number>
}

const DEFAULT_DO_ALARM_STORAGE_KEY = 'chronolog:do:multiplexed-alarms/v1'

/**
 * Multiplexes arbitrary `$schedules` and `$hooks` deadlines onto Cloudflare Durable Objects'
 * single `storage.setAlarm(scheduledTime)` slot, persisting entries across DO hibernation.
 */
export function createCloudflareDoAlarmScheduler(options: {
  readonly storage: CloudflareDoAlarmStorage
  readonly storageKey?: string
  readonly now?: () => number
}): CloudflareDoAlarmScheduler {
  const storage = options.storage
  const storageKey = options.storageKey ?? DEFAULT_DO_ALARM_STORAGE_KEY
  const now = options.now ?? Date.now

  const loadMap = async (): Promise<Map<string, DurableAlarmEntry>> => {
    const raw = await storage.get<readonly DurableAlarmEntry[]>(storageKey)
    const map = new Map<string, DurableAlarmEntry>()
    if (Array.isArray(raw)) {
      for (const e of raw as readonly DurableAlarmEntry[]) map.set(e.id, e)
    }
    return map
  }

  const saveAndRearm = async (map: ReadonlyMap<string, DurableAlarmEntry>): Promise<void> => {
    const sorted = [...map.values()].sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    await storage.put(storageKey, sorted)
    if (sorted.length === 0) {
      await storage.deleteAlarm()
    } else {
      await storage.setAlarm(sorted[0]!.wakeAtMs)
    }
  }

  return {
    async schedule(entry) {
      const map = await loadMap()
      map.set(entry.id, entry)
      await saveAndRearm(map)
    },
    async cancel(id) {
      const map = await loadMap()
      const existed = map.delete(id)
      if (existed) await saveAndRearm(map)
      return existed
    },
    async list() {
      const map = await loadMap()
      return [...map.values()].sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    },
    async onAlarm(dispatch, currentMs = now()) {
      const map = await loadMap()
      const due = [...map.values()]
        .filter(e => e.wakeAtMs <= currentMs)
        .sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
      for (const e of due) map.delete(e.id)
      await saveAndRearm(map)
      for (const e of due) {
        await dispatch(e, currentMs)
      }
      return due.length
    },
  }
}
