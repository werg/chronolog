/** `before`, the source up to the value, and then the module, deflated and in base64. */
export function packedSource(before: string, bytes: Uint8Array): string
/** Whether `source` is what `packedSource` makes. */
export function packedMatches(source: string, before: string, bytes: Uint8Array): boolean
