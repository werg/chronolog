import { HostFaultError, hostFaultIn } from '@chronolog/canonical'

/**
 * The fault of this device for which a call of a module that comes with Chronolog was broken off, or null for any other error. Such a module refuses
 * with an answer and never traps by itself: it had no memory left, or is wrong. Either says nothing about the program that is running, whose own
 * traps are `RuntimeError`s too and are recorded.
 */
export function shippedFault(name: string, error: unknown): HostFaultError | null {
  return error instanceof WebAssembly.RuntimeError ? new HostFaultError(`${name}: broke off: ${error.message}`, { cause: error }) : hostFaultIn(error)
}

/** What `instance` of such a module exports, with `shippedFault` for what its functions throw. */
export function shippedExports<E extends object>(name: string, { exports }: WebAssembly.Instance): E {
  return Object.fromEntries(Object.entries(exports).map(([key, value]) => [key, typeof value !== 'function' ? value : (...args: unknown[]): unknown => {
    try { return (value as (...args: unknown[]) => unknown)(...args) } catch (error) { throw shippedFault(name, error) ?? error }
  }])) as E
}
