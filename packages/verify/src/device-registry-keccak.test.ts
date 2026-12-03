import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'

const proof = new URL('../../../proofs/device-registry/', import.meta.url)
const vendor = new URL('vendor/keccak/', proof)
const digest = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex')

describe('device registry Keccak adapter provenance and independent SHAKE vectors', () => {
  it('retains the published upstream software except the declared guest adapter', async () => {
    const provenance = JSON.parse(await readFile(new URL('UPSTREAM.json', vendor), 'utf8')) as {
      crate: string; version: string; crateSha256: string; changedFiles: string[]; upstreamFiles: Record<string, string>
    }
    expect(provenance.crate).toBe('keccak')
    expect(provenance.version).toBe('0.2.2')
    expect(provenance.crateSha256).toBe('d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598')
    expect(provenance.changedFiles).toEqual(['Cargo.toml', 'src/lib.rs'])
    const adapter = `        // The SDK batcher commits each input/output and adds a deferred Keccak
        // STARK assumption. Never replace this with the unconstrained syscall.
        // Native targets and reduced-round permutations retain their backend.
        #[cfg(target_os = "zkvm")]
        if ROUNDS == F1600_ROUNDS {
            return f(risc0_zkvm::guest::env::risc0_keccak_update);
        }

`
    const dependency = `
[target.'cfg(target_os = "zkvm")'.dependencies.risc0-zkvm]
version = "=3.1.0"
default-features = false
`
    for (const [file, hash] of Object.entries(provenance.upstreamFiles)) {
      const current = await readFile(new URL(file, vendor))
      if (file === 'src/lib.rs' || file === 'Cargo.toml') {
        const addition = file === 'src/lib.rs' ? adapter : dependency
        const source = current.toString('utf8')
        expect(source.split(addition), file).toHaveLength(2)
        expect(digest(source.replace(addition, '')), file).toBe(hash)
      } else {
        expect(digest(current), file).toBe(hash)
      }
    }
  })

  it('checks every fixed SHAKE stream against an independent implementation', async () => {
    const vectors = JSON.parse(await readFile(new URL('keccak-qualification/vectors.json', proof), 'utf8')) as {
      strength: number; inputLength: number; expectedHex: string
    }[]
    const lengths = [0, 1, 135, 136, 137, 167, 168, 169, 255, 256, 512, 1024]
    expect(vectors.map(vector => [vector.strength, vector.inputLength]))
      .toEqual([128, 256].flatMap(strength => lengths.map(length => [strength, length])))
    for (const vector of vectors) {
      const input = Uint8Array.from({ length: vector.inputLength }, (_, index) => (17 + index * 29) % 256)
      const expected = createHash(`shake${vector.strength}`, { outputLength: 544 }).update(input).digest('hex')
      expect(vector.expectedHex).toBe(expected)
    }
  })
})
