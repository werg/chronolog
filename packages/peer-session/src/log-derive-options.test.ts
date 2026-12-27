import { expect, it } from 'vitest'
import { assertDeriveOptions, captureLogDeriveOptions, DERIVE_OPTIONS, PROCESS_PROOF_OPTIONS } from './log-derive-options.js'

type Options = NonNullable<Parameters<typeof captureLogDeriveOptions>[0]>
const signer = 'a'.repeat(64), images = new Set(['b'.repeat(64)]), signers = new Set([signer]), verify = { default: { sample: 3 }, topics: { calc: 'always' as const } }
const moduleRoots = new Map([['f'.repeat(64), new Uint8Array([1])]])
type Whole<T> = { readonly [name in keyof T]-?: NonNullable<T[name]> }
/** One of each: a new option doesn't compile without a value here. */
const all: Whole<Omit<Options, 'processProofs'>> & { readonly processProofs: Whole<NonNullable<Options['processProofs']>> } = {
  policy: { mode: 'trust', trustedSigners: signers, threshold: 1 },
  processProofs: { hiddenPrograms: images, moduleRoots },
  verify,
  runLane: { run: () => Promise.reject(new Error('not called')), prove: () => Promise.reject(new Error('not called')), close: () => undefined },
}

it('no option gets lost on the way into a session', () => {
  expect(Object.keys(all).sort()).toEqual([...DERIVE_OPTIONS].sort())
  expect(Object.keys(all.processProofs).sort()).toEqual([...PROCESS_PROOF_OPTIONS].sort())
  expect(captureLogDeriveOptions(all)).toEqual(all)
  expect(captureLogDeriveOptions({ policy: { mode: 'execute' } })).toEqual({ policy: { mode: 'execute' } })
  expect(captureLogDeriveOptions(undefined)).toBeUndefined()
})

it('what the caller changes afterwards changes nothing', () => {
  const own = captureLogDeriveOptions(all)!
  signers.clear()
  images.clear()
  moduleRoots.clear()
  verify.default.sample = 9
  expect(own).toMatchObject({
    policy: { trustedSigners: new Set([signer]) },
    processProofs: { hiddenPrograms: new Set(['b'.repeat(64)]), moduleRoots: new Map([['f'.repeat(64), new Uint8Array([1])]]) },
    verify: { default: { sample: 3 } },
  })
})

it('an unknown one is refused by its name', () => {
  expect(() => { assertDeriveOptions({ ...all, claimAnysize: true } as Options, 'here') }).toThrow('OPTION_UNKNOWN:claimAnysize (here)')
  expect(() => { assertDeriveOptions({ ...all, processProofs: { fuel: 1 } } as unknown as Options, 'here') }).toThrow('OPTION_UNKNOWN:fuel (here.processProofs)')
})
