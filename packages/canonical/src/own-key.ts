/**
 * Sets `record[key]` where the key is data. A plain assignment to the key `__proto__` would change the
 * record's prototype instead, so its fields would then show as the record's own.
 */
export function setOwn<T>(record: Record<string, T>, key: string, value: T): void {
  if (key === '__proto__') Object.defineProperty(record, key, { value, enumerable: true, writable: true, configurable: true })
  else record[key] = value
}
