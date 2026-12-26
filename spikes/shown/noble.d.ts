// Type declarations for sibling packages symlinked by spikes/shown/scripts/link.sh.
declare module '@noble/hashes/blake3' {
  export interface Blake3Opts {
    readonly dkLen?: number
    readonly key?: Uint8Array
    readonly context?: Uint8Array
  }
  export function blake3(msg: Uint8Array, opts?: Blake3Opts): Uint8Array
}

declare module '@noble/post-quantum/ml-kem.js' {
  export interface MlKem768 {
    keygen(seed?: Uint8Array): { readonly publicKey: Uint8Array; readonly secretKey: Uint8Array }
    encapsulate(publicKey: Uint8Array, msg?: Uint8Array): { readonly cipherText: Uint8Array; readonly sharedSecret: Uint8Array }
    decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array
  }
  export const ml_kem768: MlKem768
}
