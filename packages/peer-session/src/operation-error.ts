/** A session failure with a stable code across direct and owner-port calls. */
export class SessionError extends Error {
  constructor(readonly code: string, message = code, options?: ErrorOptions) {
    super(message, options)
    this.name = 'SessionError'
  }
}

export const unknownTopic = (topic: string): SessionError => new SessionError('UNKNOWN_TOPIC', `UNKNOWN_TOPIC:${topic}`)
/** The topic is there, and its program can't be asked here: it has none, or that isn't loaded. */
export const topicNotQueryable = (topic: string): SessionError => new SessionError('SESSION_TOPIC_NOT_QUERYABLE', `SESSION_TOPIC_NOT_QUERYABLE:${topic}`)

/** Only scalar diagnostic fields cross an owner port. No inputs, stack or nested causes. */
export function errorDetails(error: unknown): Partial<Record<'operationId' | 'reason' | 'outcome' | 'phase', string>> {
  const details: ReturnType<typeof errorDetails> = {}
  if (error !== null && typeof error === 'object') {
    for (const key of ['operationId', 'reason', 'outcome', 'phase'] as const) {
      const field = (error as Record<string, unknown>)[key]
      if (typeof field === 'string') details[key] = field
    }
  }
  return details
}

/** Preserve the original exception type and cancellation identity whenever possible. */
export function operationError(error: unknown, operationId: string | undefined, phase: string): unknown {
  if (!operationId) return error
  const cause = error instanceof Error ? error : new Error(String(error), { cause: error })
  const details = errorDetails(cause)
  const shared = details.operationId !== undefined && details.operationId !== operationId
  const fields = { ...details, operationId, phase: shared ? phase : details.phase ?? phase }
  const wrap = () => Object.assign(new Error(cause.message, { cause }), fields, {
    name: cause.name, code: (cause as Error & { code?: unknown }).code,
  })
  // One transport failure can reject several pending calls at once.
  if (shared) return wrap()
  try { return Object.assign(cause, fields) }
  catch { return wrap() }
}
