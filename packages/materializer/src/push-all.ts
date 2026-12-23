/** `to.push(...from)` for a list of any length: an engine takes only so many arguments in a call, each another number. */
export function pushAll<T>(to: T[], from: Iterable<T>): void {
  for (const item of from) to.push(item)
}
