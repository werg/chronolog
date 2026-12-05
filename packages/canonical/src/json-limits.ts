/** Shared data-domain limits. Encoded operations include their own envelope overhead. */
export const JSON_VALUE_LIMITS: Readonly<{ maxBytes: number; maxNodes: number; maxDepth: number }> = Object.freeze({ maxBytes: 16 * 1024 * 1024, maxNodes: 1_000_000, maxDepth: 32 })
export const JSON_MAX_VALUES = JSON_VALUE_LIMITS.maxNodes
