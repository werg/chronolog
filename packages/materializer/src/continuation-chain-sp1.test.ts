import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, contentResourceHashes, parseCasRef } from '@chronolog/records'
import {
  CONTINUATION_DEFINITION_FORMAT,
  CONTINUATION_SEED_FORMAT,
  CONTINUATION_SP1_STATE_FORMAT,
  CONTINUATION_STEP_FORMAT,
  ContinuationChain,
  advanceContinuationFromSp1Chain,
  putContinuationDefinition,
  putContinuationSeed,
  putContinuationSp1State,
  readContinuationSp1State,
  verifyContinuationSp1ChainProof,
  type ContinuationDefinition,
  type ContinuationSeed,
  type ContinuationSp1State,
} from './continuation-chain.js'
import { DerivationTable } from './derivation-table.js'
import { WASI_SP1_AGGREGATOR_VK, WASI_SP1_QUANTUM_VK } from './sp1-guest-artifacts.js'
import { parseWasiProcessChainJournal, putWasiProcessChainProof } from './wasi-process-proof.js'
import { FuelMeter } from './wasm-sandbox.js'

const CHAIN_3_DIR = new URL('../../../proofs/wasi/fixtures/proofs-sp1/chain-3/', import.meta.url)

function readChain3Fixture() {
  const receipt = new Uint8Array(readFileSync(fileURLToPath(new URL('receipt.bin', CHAIN_3_DIR))))
  const journalBytes = new Uint8Array(readFileSync(fileURLToPath(new URL('journal.json', CHAIN_3_DIR))))
  const vk = new Uint8Array(readFileSync(fileURLToPath(new URL('vk.bin', CHAIN_3_DIR))))
  const checkpoint = new Uint8Array(readFileSync(fileURLToPath(new URL('checkpoint.bin', CHAIN_3_DIR))))
  const journalText = new TextDecoder().decode(journalBytes)
  const stmt = parseWasiProcessChainJournal(journalText)
  return { receipt, checkpoint, journalText, vkHex: bytesToHex(vk), stmt }
}

async function setupSp1ChainEnv() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const fx = readChain3Fixture()
  const putJson = async (value: JsonValue) =>
    `cas:sha256-${await cas.put(utf8(canonicalJson(value)), contentResourceHashes([value]), 'public')}`

  const revision = await putJson({ revision: 1 })
  const fn = await putJson({ kind: 'sp1-quantum-continuation', module: fx.stmt.module })
  const authorityRef = await putJson({ authorized: true, anchor: 'sp1-chain-3' })
  const definition: ContinuationDefinition = {
    format: CONTINUATION_DEFINITION_FORMAT,
    logId: 'a'.repeat(64),
    topic: 'vm/sp1-float',
    incarnation: 'b'.repeat(64),
    revision,
    fn,
    inputs: [],
    quantumWork: 2000,
    clock: { epochNanoseconds: '1000', nanosecondsPerWorkUnit: '1' },
  }
  const definitionRef = await putContinuationDefinition(cas, definition)

  const initialState: ContinuationSp1State = {
    format: CONTINUATION_SP1_STATE_FORMAT,
    module: fx.stmt.module,
    maxMemoryBytes: fx.stmt.maxMemoryBytes,
    stepIndex: 0,
    ramRoot: fx.stmt.startRamRoot,
    checkpointRoot: fx.stmt.startCheckpointRoot,
    status: 'runnable',
  }
  const initialStateRef = await putContinuationSp1State(cas, initialState, 'public')

  const seed: ContinuationSeed = {
    format: CONTINUATION_SEED_FORMAT,
    definition: definitionRef,
    sequence: 0,
    stateRef: initialStateRef,
    status: 'runnable',
    authorityRef,
  }
  const seedRef = await putContinuationSeed(cas, seed)

  const chainProof = await putWasiProcessChainProof(cas, {
    receipt: fx.receipt,
    chainJournal: fx.journalText,
    aggregatorVk: WASI_SP1_AGGREGATOR_VK,
  })

  // Sandbox that fails if ANY Wasm instruction is ever executed locally.
  const table = new DerivationTable({
    cas,
    allowed: new Set([fn]),
    policy: { mode: 'execute' },
    claims: () => [],
    sandbox: {
      invoke: () => {
        throw new Error('UNEXPECTED_LOCAL_EXECUTION')
      },
    },
  })

  const chain = await ContinuationChain.open({
    cas,
    table,
    definition,
    seedRef,
    acceptSeed: async saved => saved.authorityRef === authorityRef,
  })

  return {
    cas,
    fx,
    definition,
    definitionRef,
    initialState,
    initialStateRef,
    seedRef,
    chainProof,
    chain,
  }
}

describe('ContinuationChain <-> SP1 recursive multi-quantum chain proof integration', () => {
  it('advances a ContinuationChain frontier from step 0 -> step 3 via real GPU-proved chain-3 receipt with zero local execution', async () => {
    const { cas, fx, definition, definitionRef, initialState, initialStateRef, seedRef, chainProof, chain } =
      await setupSp1ChainEnv()

    expect(fx.vkHex).toBe(WASI_SP1_AGGREGATOR_VK)
    expect(fx.stmt.startRamRoot).toBe('3f19ac396750eff4908460104264c3c0c8a50b962127c15b0bce4e3c2a1a4776')
    expect(fx.stmt.endRamRoot).toBe('0b300eac425090992de18ea60b3b40428aa8bcb557e3660e49706bef2fa326e2')
    expect(fx.stmt.totalFuelUsed).toBe(4821)

    // Round-trip initial SP1 state node in CAS
    expect(await readContinuationSp1State(cas, initialStateRef, 'public')).toEqual(initialState)
    expect(chain.frontier).toEqual({
      ref: seedRef,
      sequence: 0,
      stateRef: initialStateRef,
      status: 'runnable',
    })

    // Advance live ContinuationChain frontier 0 -> 3 without executing a single Wasm instruction!
    const advanced = await chain.advanceFromSp1Chain({
      chainProof,
      endCheckpoint: fx.checkpoint,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expectedSteps: 3,
      expectedFuelUsed: 4821,
    })

    expect(advanced.sequence).toBe(3)
    expect(advanced.stepsAdvanced).toBe(3)
    expect(advanced.fuelUsed).toBe(4821)
    expect(advanced.status).toBe('terminated')
    expect(advanced.definition).toBe(definitionRef)
    expect(advanced.state).toEqual({
      format: CONTINUATION_SP1_STATE_FORMAT,
      module: fx.stmt.module,
      maxMemoryBytes: 16_777_216,
      stepIndex: 3,
      ramRoot: fx.stmt.endRamRoot,
      checkpointRoot: fx.stmt.endCheckpointRoot,
      status: 'terminated',
    })

    // Chain frontier updated atomically in-place
    expect(chain.frontier).toEqual({
      ref: advanced.ref,
      sequence: 3,
      stateRef: advanced.stateRef,
      status: 'terminated',
    })

    // Verified toState and canonical ContinuationStep are persisted in CAS
    expect(await readContinuationSp1State(cas, advanced.stateRef, 'public')).toEqual(advanced.state)
    const stepNode = await cas.get(parseCasRef(advanced.ref), 'public')
    expect(stepNode).not.toBeNull()
    const storedStep = JSON.parse(new TextDecoder().decode(stepNode!.bytes))
    expect(storedStep).toEqual({
      format: CONTINUATION_STEP_FORMAT,
      definition: definitionRef,
      predecessor: seedRef,
      sequence: 3,
      stateRef: advanced.stateRef,
      status: 'terminated',
      intentionsRef: null,
      derivationHash: parseCasRef(chainProof.chainJournalRef),
      outputRef: chainProof.receiptRef,
      readsRef: chainProof.chainJournalRef,
    })

    // Standalone verifyContinuationSp1ChainProof confirms exact fromState -> toState parity & deterministic fuel
    const fuel1 = new FuelMeter(8_000_000)
    const fuel2 = new FuelMeter(8_000_000)
    const verified1 = await verifyContinuationSp1ChainProof(cas, {
      definition,
      fromStateRef: initialStateRef,
      toStateRef: advanced.stateRef,
      chainProof,
      endCheckpoint: fx.checkpoint,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expectedSteps: 3,
      expectedFuelUsed: 4821,
      fuel: fuel1,
    })
    const verified2 = await verifyContinuationSp1ChainProof(cas, {
      definition,
      fromStateRef: initialStateRef,
      toStateRef: advanced.stateRef,
      chainProof,
      endCheckpoint: fx.checkpoint,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      fuel: fuel2,
    })
    expect(verified1.statement).toEqual(fx.stmt)
    expect(verified2.statement).toEqual(fx.stmt)
    expect(fuel1.used).toBe(fuel2.used)

    // Terminated frontier cannot be advanced further
    await expect(
      chain.advanceFromSp1Chain({ chainProof, endCheckpoint: fx.checkpoint, trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]) }),
    ).rejects.toThrow('CONTINUATION_NOT_RUNNABLE')
  }, 120_000)

  it('refuses mismatched startRamRoot, endRamRoot, wrong fromStep/toStep, untrusted step VK, and tampered chain receipt', async () => {
    const { cas, fx, definition, initialState, initialStateRef, seedRef, chainProof } =
      await setupSp1ChainEnv()

    const goodToState: ContinuationSp1State = {
      format: CONTINUATION_SP1_STATE_FORMAT,
      module: fx.stmt.module,
      maxMemoryBytes: fx.stmt.maxMemoryBytes,
      stepIndex: 3,
      ramRoot: fx.stmt.endRamRoot,
      checkpointRoot: fx.stmt.endCheckpointRoot,
      status: 'terminated',
    }
    const goodToStateRef = await putContinuationSp1State(cas, goodToState, 'public')

    // 1. Mismatched startRamRoot
    const badStartRamRef = await putContinuationSp1State(cas, {
      ...initialState,
      ramRoot: '00'.repeat(32),
    })
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: badStartRamRef,
        toStateRef: goodToStateRef,
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')
    await expect(
      advanceContinuationFromSp1Chain(cas, {
        definition,
        frontier: { ref: seedRef, sequence: 0, stateRef: badStartRamRef, status: 'runnable' },
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')

    // 2. Mismatched endRamRoot
    const badEndRamRef = await putContinuationSp1State(cas, {
      ...goodToState,
      ramRoot: 'ff'.repeat(32),
    })
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: initialStateRef,
        toStateRef: badEndRamRef,
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')

    // 3. Wrong fromStep (state at stepIndex 1 vs proof starting at fromStep 0)
    const wrongFromStepRef = await putContinuationSp1State(cas, {
      ...initialState,
      stepIndex: 1,
    })
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: wrongFromStepRef,
        toStateRef: goodToStateRef,
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')

    // 4. Wrong toStep (state at stepIndex 4 vs proof ending at toStep 2 -> stepIndex 3)
    const wrongToStepRef = await putContinuationSp1State(cas, {
      ...goodToState,
      stepIndex: 4,
    })
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: initialStateRef,
        toStateRef: wrongToStepRef,
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')

    // 5. Wrong expectedSteps / expectedFuelUsed
    await expect(
      advanceContinuationFromSp1Chain(cas, {
        definition,
        frontier: { ref: seedRef, sequence: 0, stateRef: initialStateRef, status: 'runnable' },
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
        expectedSteps: 2,
      }),
    ).rejects.toThrow('CONTINUATION_SP1_STEP_MISMATCH')
    await expect(
      advanceContinuationFromSp1Chain(cas, {
        definition,
        frontier: { ref: seedRef, sequence: 0, stateRef: initialStateRef, status: 'runnable' },
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
        expectedFuelUsed: 5025,
      }),
    ).rejects.toThrow('CONTINUATION_SP1_FUEL_MISMATCH')

    // Other slices, another input or files that nobody compared are not the work that the definition asks for
    const ask = { definition, fromStateRef: initialStateRef, toStateRef: goodToStateRef, chainProof, endCheckpoint: fx.checkpoint, trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]) }
    await expect(verifyContinuationSp1ChainProof(cas, { ...ask, stdin: [new Uint8Array(), utf8('x')] })).rejects.toThrow('CONTINUATION_SP1_INPUT_MISMATCH')
    await expect(verifyContinuationSp1ChainProof(cas, { ...ask, stdin: Array.from({ length: 4 }, () => new Uint8Array()) })).rejects.toThrow('CONTINUATION_SP1_INPUT_MISMATCH')
    await expect(advanceContinuationFromSp1Chain(cas, {
      definition: { ...definition, quantumWork: 1999 },
      frontier: { ref: seedRef, sequence: 0, stateRef: initialStateRef, status: 'runnable' },
      chainProof, endCheckpoint: fx.checkpoint, trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
    })).rejects.toThrow('CONTINUATION_SP1_WORK_MISMATCH')
    await expect(verifyContinuationSp1ChainProof(cas, { ...ask, definition: { ...definition, inputs: [{ name: 'file', ref: initialStateRef }] } })).rejects.toThrow('CONTINUATION_SP1_INPUTS')

    // 6. Untrusted step VK
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: initialStateRef,
        toStateRef: goodToStateRef,
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set(['00'.repeat(32)]),
      }),
    ).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(
      advanceContinuationFromSp1Chain(cas, {
        definition,
        frontier: { ref: seedRef, sequence: 0, stateRef: initialStateRef, status: 'runnable' },
        chainProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set(['00'.repeat(32)]),
      }),
    ).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    // The checkpoint that the proof names says whether the program has ended, and not whoever hands it over
    const goesOn = fx.checkpoint.slice()
    goesOn[16]! ^= 2
    const runnableRef = await putContinuationSp1State(cas, { ...goodToState, status: 'runnable' })
    const trustedStepVks = new Set([WASI_SP1_QUANTUM_VK]), from = { definition, fromStateRef: initialStateRef, chainProof, trustedStepVks }
    await expect(verifyContinuationSp1ChainProof(cas, { ...from, toStateRef: runnableRef, endCheckpoint: goesOn })).rejects.toThrow('CONTINUATION_SP1_CHECKPOINT_MISMATCH')
    await expect(verifyContinuationSp1ChainProof(cas, { ...from, toStateRef: runnableRef, endCheckpoint: fx.checkpoint })).rejects.toThrow('CONTINUATION_SP1_STATE_MISMATCH')

    // 7. Tampered chain receipt bytes
    const tamperedReceipt = fx.receipt.slice()
    tamperedReceipt[tamperedReceipt.length - 1]! ^= 1
    const tamperedProof = await putWasiProcessChainProof(cas, {
      receipt: tamperedReceipt,
      chainJournal: fx.journalText,
      aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })
    await expect(
      verifyContinuationSp1ChainProof(cas, {
        definition,
        fromStateRef: initialStateRef,
        toStateRef: goodToStateRef,
        chainProof: tamperedProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(
      advanceContinuationFromSp1Chain(cas, {
        definition,
        frontier: { ref: seedRef, sequence: 0, stateRef: initialStateRef, status: 'runnable' },
        chainProof: tamperedProof,
        endCheckpoint: fx.checkpoint,
        trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      }),
    ).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)
})
