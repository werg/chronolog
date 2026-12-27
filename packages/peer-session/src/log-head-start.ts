/** A write that perhaps changes nothing: its programs begin first, and it goes out only once it is known that it does, or when they take a while. */

/** For how long nobody hears of it. Whoever asks for something that only reads mostly has the answer by then, and nobody else notices the delay of a write. */
export const HEAD_START_MS = 120

/**
 * Begin `run`. If it ends within `ms` and `reads` says that it changed nothing, that is the answer. Otherwise `write` sends it, and the run goes on: whoever folds the
 * write here joins it. An abort of `signal` counts until `write` is through. It stops the run, and nothing goes out.
 */
export async function readOrWrite<R, W>({ run, reads, write, signal, ms = HEAD_START_MS }: {
  readonly run: (signal: AbortSignal) => Promise<R>
  readonly reads: (found: R) => boolean
  readonly write: () => Promise<W>
  readonly signal?: AbortSignal | undefined
  readonly ms?: number
}): Promise<{ readonly read: R } | { readonly written: W }> {
  signal?.throwIfAborted()
  const stop = new AbortController(), stopped = () => { stop.abort(signal!.reason) }
  signal?.addEventListener('abort', stopped, { once: true })
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    // What goes wrong in it the fold of the write meets too, which knows what to do about it
    const found = run(stop.signal).then(read => ({ read }), () => null)
    const late = new Promise<null>(resolve => {
      timer = setTimeout(() => { resolve(null) }, ms)
      stop.signal.addEventListener('abort', () => { resolve(null) }, { once: true })
    })
    const first = await Promise.race([found, late])
    signal?.throwIfAborted()
    if (first !== null && reads(first.read)) return first
    return { written: await write() }
  } catch (error) {
    // Nobody waits for it any more
    stop.abort(error)
    throw error
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', stopped)
  }
}
