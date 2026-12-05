import type { OperationInspection } from './operation.js'

interface ObservableOperations {
  readonly signal: AbortSignal
  readonly operations: { get(id: string): Promise<{ inspect(): Promise<OperationInspection> } | null> }
  onChange(listener: () => void): () => void
  onStatus(listener: () => void): () => void
  onFacts(listener: () => void): () => void
}

/** A bounded, cancellation-safe view of all independent facts about one retained intent. */
export function observeOperation(session: ObservableOperations, options: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<OperationInspection> {
  if (typeof options.operationId !== 'string' || !options.operationId) throw Error('OPERATION_ID_REQUIRED')
  return {
    [Symbol.asyncIterator]() {
      const stopped = new AbortController()
      const signal = AbortSignal.any([session.signal, stopped.signal, ...(options.signal === undefined ? [] : [options.signal])])
      const generator = (async function* () {
        let dirty = true, wake: (() => void) | undefined
        const invalidate = (): void => { dirty = true; wake?.(); wake = undefined }
        const stops = [session.onChange(invalidate), session.onStatus(invalidate), session.onFacts(invalidate)]
        signal.addEventListener('abort', invalidate)
        try {
          while (!signal.aborted) {
            if (!dirty) await new Promise<void>(resolve => { wake = resolve })
            if (signal.aborted) break
            dirty = false
            const operation = await session.operations.get(options.operationId)
            if (operation === null) continue
            const inspection = await operation.inspect()
            if (!signal.aborted) yield inspection
          }
        } finally {
          for (const stop of stops) stop()
          signal.removeEventListener('abort', invalidate)
        }
      })()
      return {
        next: () => generator.next(),
        return: async () => { stopped.abort(); return generator.return() },
        throw: async (error: unknown) => { stopped.abort(); return generator.throw(error) },
      }
    },
  }
}
