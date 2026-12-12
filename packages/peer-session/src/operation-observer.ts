interface ObservableOperations<T> {
  readonly signal: AbortSignal
  readonly operations: { get(id: string): Promise<{ inspect(): Promise<T> } | null> }
  onChange(listener: () => void): () => void
  onStatus(listener: () => void): () => void
  onFacts?(listener: () => void): () => void
}

/** A bounded, cancellation-safe view of all independent facts about one retained intent. */
export function observeOperation<T>(
  session: ObservableOperations<T>,
  options: { readonly operationId: string; readonly signal?: AbortSignal },
  policy?: { key: (value: T) => string, terminal: (value: T) => boolean },
): AsyncIterable<T> {
  if (typeof options.operationId !== 'string' || !options.operationId) throw Error('OPERATION_ID_REQUIRED')
  return {
    [Symbol.asyncIterator]() {
      const stopped = new AbortController()
      const signal = AbortSignal.any([session.signal, stopped.signal, ...(options.signal === undefined ? [] : [options.signal])])
      const generator = (async function* () {
        let dirty = true, wake: (() => void) | undefined
        const invalidate = (): void => { dirty = true; wake?.(); wake = undefined }
        if (signal.aborted) return
        let last: string | undefined
        const stops = [session.onChange(invalidate), session.onStatus(invalidate), session.onFacts?.(invalidate)]
        const dispose = () => {
          for (const stop of stops.splice(0)) stop?.()
          invalidate()
        }
        signal.addEventListener('abort', dispose, { once: true })
        try {
          while (!signal.aborted) {
            if (!dirty) await new Promise<void>(resolve => { wake = resolve })
            if (signal.aborted) break
            dirty = false
            const operation = await session.operations.get(options.operationId)
            if (operation === null) continue
            const inspection = await operation.inspect()
            if (signal.aborted) break
            if (policy) {
              const key = policy.key(inspection)
              if (last === key) continue
              last = key
              if (policy.terminal(inspection)) {
                dispose()
                yield inspection
                return
              }
            }
            yield inspection
          }
        } finally {
          dispose()
          signal.removeEventListener('abort', dispose)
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
