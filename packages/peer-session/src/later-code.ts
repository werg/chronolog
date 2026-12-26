/** Code that loads with its first use. `now` is the module once it is here, for calls that need not wait. */
export interface LaterCode<T> {
  (): Promise<T>
  now: T | null
}

/** A load that failed, as it does with no connection, is not kept: the next use asks again. */
export function laterCode<T>(load: () => Promise<T>): LaterCode<T> {
  let loading: Promise<T> | null = null
  const code: LaterCode<T> = Object.assign(
    () => loading ??= load().then(module => (code.now = module), (err: unknown) => { loading = null; throw err }),
    { now: null },
  )
  return code
}
