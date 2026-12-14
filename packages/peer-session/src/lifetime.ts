/** Stop this owner's wait without claiming that an already started effect was cancelled. */
export function awaitOwnedTask<T>(signal: AbortSignal, call: () => T | PromiseLike<T>): Promise<T> {
  signal.throwIfAborted()
  return new Promise<T>((resolve, reject) => {
    const clear = (): void => signal.removeEventListener('abort', abort)
    const abort = (): void => { clear(); reject(signal.reason) }
    signal.addEventListener('abort', abort, { once: true })
    let result: T | PromiseLike<T>
    try { result = call() }
    catch (error) { clear(); reject(error); return }
    void Promise.resolve(result).then(value => {
      clear()
      if (signal.aborted) reject(signal.reason)
      else resolve(value)
    }, error => { clear(); reject(error) })
  })
}

/** Run `flush` whenever the page is hidden or unloaded (browsers); returns the cleanup, or undefined elsewhere. */
export function onPageHidden(flush: () => void): (() => void) | undefined {
  const doc = (globalThis as { readonly document?: { readonly visibilityState?: string; addEventListener?(type: string, fn: () => void): void; removeEventListener?(type: string, fn: () => void): void } }).document
  const win = globalThis as { addEventListener?(type: string, fn: () => void): void; removeEventListener?(type: string, fn: () => void): void }
  if (doc?.addEventListener === undefined || typeof win.addEventListener !== 'function') return undefined
  const onHidden = (): void => { if (doc.visibilityState !== 'visible') flush() }
  doc.addEventListener('visibilitychange', onHidden)
  win.addEventListener('pagehide', onHidden)
  return () => { doc.removeEventListener?.('visibilitychange', onHidden); win.removeEventListener?.('pagehide', onHidden) }
}
