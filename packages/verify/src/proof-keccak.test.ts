import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'

const proof = new URL('../../../proofs/common/', import.meta.url)
const vendor = new URL('vendor/keccak/', proof)
const digest = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex')

describe('proof Keccak adapter provenance', () => {
  it('retains the published upstream software except the declared guest adapter', async () => {
    const provenance = JSON.parse(await readFile(new URL('UPSTREAM.json', vendor), 'utf8')) as {
      upstreamFiles: Record<string, string>
    }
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
})
