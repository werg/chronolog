import { importSigningPrivateKey, type SigningPrivateKey } from '@chronolog/protocol'

export const ref = (number: number): string => number.toString(16).padStart(64, '0')
export async function testSigningKeys(count = 4): Promise<readonly SigningPrivateKey[]> {
  return Promise.all(Array.from({ length: count }, (_, i) => importSigningPrivateKey(new Uint8Array(32).fill(i + 1))))
}
