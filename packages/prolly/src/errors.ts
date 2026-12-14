export class ProllyMissingNodeError extends Error {
  readonly code = 'PROLLY_NODE_MISSING' as const

  constructor(readonly hash: string, readonly kind: 'node' | 'value') {
    super(`PROLLY_NODE_MISSING: ${hash}`)
    this.name = 'ProllyMissingNodeError'
  }
}

export function isProllyMissingNodeError(err: unknown): err is ProllyMissingNodeError {
  return typeof err === 'object' && err !== null &&
    'code' in err && err.code === 'PROLLY_NODE_MISSING' &&
    'hash' in err && typeof err.hash === 'string' &&
    'kind' in err && (err.kind === 'node' || err.kind === 'value')
}
