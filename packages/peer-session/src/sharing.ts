import type { ApplicationChange } from './session-types.js'
import type { ObservationPacket } from './observations.js'

/** A transport-independent bridge: either endpoint may be a browser, worker or native owner. */
export function followObservation(options: {
  readonly source: {
    readonly observations: { share(name: string, target: string): Promise<ObservationPacket> }
    onChange(listener: (change: ApplicationChange) => void): () => void
  }
  readonly target: {
    readonly logId: string
    readonly observations: { receive(packet: ObservationPacket): Promise<unknown> }
  }
  readonly exportName: string
  readonly onError?: (error: unknown) => void
}) {
  let stopped = false, dirty = false, running: Promise<void> | null = null
  let retry: ReturnType<typeof setTimeout> | undefined, delay = 250
  const sync = (): Promise<void> => {
    if (stopped) return Promise.resolve()
    dirty = true
    clearTimeout(retry)
    if (running !== null) return running
    running = Promise.resolve().then(async () => {
      while (dirty && !stopped) {
        dirty = false
        const packet = await options.source.observations.share(options.exportName, options.target.logId)
        if (!stopped) await options.target.observations.receive(packet)
        delay = 250
      }
    }).catch(error => {
      if (!stopped) {
        dirty = true
        retry = setTimeout(() => { void sync().catch(next => options.onError?.(next)) }, delay)
        delay = Math.min(30000, delay * 2)
      }
      throw error
    }).finally(() => { running = null })
    return running
  }
  const unsubscribe = options.source.onChange(() => { void sync().catch(error => options.onError?.(error)) })
  const ready = sync()
  // The caller can await ready; attaching a handler also avoids unhandled initial failures.
  void ready.catch(error => options.onError?.(error))
  return { ready, sync, close: () => { stopped = true; clearTimeout(retry); unsubscribe() } }
}
