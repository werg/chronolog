/**
 * Says a fault of ours that nobody waits for: something in the background failed, and whoever called has long gone on. As an uncaught error it would end a
 * Node process with all else in it. A page says it like one that nobody caught, and so do our tests (tools/lib/vitest-loud.ts), where the run fails by it.
 */
export function reportFault(error: unknown): void {
  const { reportError } = globalThis as { reportError?: (error: unknown) => void }
  if (reportError !== undefined) reportError(error)
  else console.error(error)
}
