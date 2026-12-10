interface Limits {
  readonly initial: number
  readonly maximum: number | null
  readonly shared: boolean
}
interface AbiItem {
  readonly name: string
  readonly kind: 'function' | 'table' | 'memory' | 'global'
  readonly type?: string
}
export interface NativeContinuationInventory {
  readonly format: 'chronolog-native-program-inventory/v1'
  readonly memories: readonly (Limits & { readonly imported: boolean; readonly maximum: number })[]
  readonly tables: readonly Limits[]
  readonly dataSegments: readonly { readonly memory: number | null; readonly size: number }[]
  readonly elementSegments: readonly { readonly table: number; readonly length: number }[]
  readonly imports: readonly (AbiItem & { readonly module: string })[]
  readonly exports: readonly (AbiItem & { readonly index: number })[]
  readonly start: number | null
  readonly globals: readonly string[]
  readonly mutable: readonly { readonly internal: string; readonly exported: string; readonly saved: string }[]
  readonly controls: {
    readonly pollEnabled: string
    readonly growRefused: string
    readonly asyncifyState: string
    readonly asyncifyData: string
  }
}
export function inspectNativeContinuationModule(bytes: Uint8Array): NativeContinuationInventory
export function validateNativeContinuationInventory(program: unknown, bytes: Uint8Array): NativeContinuationInventory
