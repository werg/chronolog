export type ProtocolErrorCode =
  | 'CBOR_INVALID'
  | 'CBOR_NON_CANONICAL'
  | 'CBOR_LIMIT_EXCEEDED'
  | 'SCHEMA_INVALID'
  | 'UNSUPPORTED_VERSION'
  | 'INTEGER_OUT_OF_RANGE'
  | 'INVALID_UTF8'
  | 'INVALID_KEY'
  | 'INVALID_SIGNATURE'
  | 'DIGEST_MISMATCH'
  | 'WRONG_DOMAIN'
  | 'DUPLICATE_TRANSACTION'

export class ProtocolError extends Error {
  public readonly code: ProtocolErrorCode
  public readonly details: Readonly<Record<string, unknown>> | undefined

  public constructor(
    code: ProtocolErrorCode,
    message: string,
    details?: Readonly<Record<string, unknown>>,
  ) {
    super(message)
    this.name = 'ProtocolError'
    this.code = code
    this.details = details
  }

  public toJSON(): Readonly<Record<string, unknown>> {
    return this.details === undefined
      ? { name: this.name, code: this.code, message: this.message }
      : { name: this.name, code: this.code, message: this.message, details: this.details }
  }
}

export function protocolInvariant(
  condition: unknown,
  code: ProtocolErrorCode,
  message: string,
  details?: Readonly<Record<string, unknown>>,
): asserts condition {
  if (!condition) throw new ProtocolError(code, message, details)
}

const HOST_FAULT_BRAND = Symbol.for('chronolog.HostFaultError')

/**
 * This device could not do the work: a storage read or write failed, there was no memory below the limit of a program, the engine's stack
 * was full, a module could not be loaded. It says nothing about the program, the message or the signature at hand, so nobody records it as an
 * outcome or refuses anything for good because of it: the same is tried again later.
 */
export class HostFaultError extends Error {
  readonly code = 'HOST_FAULT' as const
  readonly [HOST_FAULT_BRAND] = true
  constructor(readonly detail: string, options?: ErrorOptions) {
    super(`HOST_FAULT: ${detail}`, options)
    this.name = 'HostFaultError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (HOST_FAULT_BRAND in value || Object.prototype.isPrototypeOf.call(HostFaultError.prototype, value))
  }
}

/** The fault of this device that an error stands for, or null: also a full stack (in Firefox an `InternalError`) and an allocation that failed. */
export function hostFaultIn(error: unknown): HostFaultError | null {
  if (error instanceof HostFaultError) return error
  const device = error instanceof Error && (error.name === 'InternalError' ||
    (error instanceof RangeError && /call stack|too much recursion|allocation failed|could not allocate|cannot allocate|out of memory/iu.test(error.message)))
  return device ? new HostFaultError(String(error), { cause: error }) : null
}

/** For a `catch` that takes an error for an answer (malformed, not signed): a fault of this device is no answer, and goes on up. */
export function throwHostFault(error: unknown): void {
  const fault = hostFaultIn(error)
  if (fault !== null) throw fault
}
