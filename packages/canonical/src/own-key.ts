/**
 * Sets `record[key]` where the key is data. A plain assignment to the key `__proto__` would change the
 * record's prototype instead, so its fields would then show as the record's own.
 */
export function setOwn<T>(record: Record<string, T>, key: string, value: T): void {
  if (key === '__proto__') Object.defineProperty(record, key, { value, enumerable: true, writable: true, configurable: true })
  else record[key] = value
}

/** `record`'s value for a key taken from data; undefined where it has none of its own (`constructor`, `__proto__`). */
export function getOwn<T>(record: Readonly<Record<string, T>> | undefined, key: string): T | undefined {
  return record !== undefined && Object.hasOwn(record, key) ? record[key] : undefined
}
