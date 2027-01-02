/**
 * Shared 179-byte `zk-seat.wasm` statement decoder used by `@chronolog/state-tree/shown`
 * and `@chronolog/zk-seat`.
 */

export const STATEMENT_BYTES = 179

export type ZkShownShape = 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'

export interface DecodedZkStatement {
  readonly shape: ZkShownShape
  readonly depth: number
  readonly isPrivate: boolean
  readonly listRoot: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly forbiddenCohortsMask: bigint
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly least: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
}

function readU96le(bytes: Uint8Array, offset: number): bigint {
  let out = 0n
  for (let i = 11; i >= 0; i--) out = (out << 8n) | BigInt(bytes[offset + i]!)
  return out
}

/** Decode a 179-byte `zk-seat.wasm` statement buffer into structured fields. */
export function decodeZkStatement(statement: Uint8Array): DecodedZkStatement {
  if (statement.length !== STATEMENT_BYTES) throw new Error(`ZK_SHOWN: statement must be ${STATEMENT_BYTES} bytes`)
  const code = statement[0]!
  const shape: ZkShownShape | null = code === 0 ? 'seat'
    : code === 1 ? 'message'
    : code === 2 ? 'total'
    : code === 3 ? 'lasting'
    : code === 4 ? 'map_message'
    : code === 5 ? 'balance'
    : null
  if (shape === null) throw new Error(`ZK_SHOWN: unknown shape code ${code}`)
  const depth = statement[1]!
  const priv = statement[2]!
  const maxDepth = shape === 'seat' || shape === 'lasting' ? 32 : shape === 'message' || shape === 'total' ? 48 : shape === 'map_message' ? 52 : 55
  if (depth < 1 || depth > maxDepth || (priv !== 0 && priv !== 1)) throw new Error('ZK_SHOWN: invalid header')
  if ((shape === 'map_message' || shape === 'balance') && priv !== 1) throw new Error('ZK_SHOWN: private statement must set priv=1')
  const view = new DataView(statement.buffer, statement.byteOffset, statement.byteLength)
  return {
    shape,
    depth,
    isPrivate: priv === 1,
    listRoot: statement.slice(3, 35),
    mark: statement.slice(35, 67),
    scope: statement.slice(67, 99),
    cohortsMask: view.getBigUint64(99, true),
    forbiddenCohortsMask: view.getBigUint64(107, true),
    validAtMinute: view.getUint32(115, true),
    secretBeforeMinute: view.getUint32(119, true),
    memberSinceMaxMinute: view.getUint32(123, true),
    least: readU96le(statement, 127),
    msgKind: view.getUint32(139, true),
    to: view.getUint32(143, true),
    purpose: statement.slice(147, 179),
  }
}
