import {
  assertCanonicalCbor, assertKnownOptions, bytesToHex, CanonicalError, compareEntryKeys, DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor, equalBytes, optionKeys, sha256Sync, utf8, type CborMapKey, type CborValue,
} from '@chronolog/canonical'
import { USAGE_COUNTER_KINDS, type UsageVector } from '@chronolog/kernel'
import {
  casRef, decodeTreeNode, DEFAULT_CAS_MAX_CHUNK_BYTES, encodeTreeNode, normalizePosixPath, parseCasRef, putBlobDag, putTreeDag,
  readBlobDag, readMerklePageGraph, tryParseCasRef,
  type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import type { DerivationRunner } from './derivation.js'
import { compileWasiProcessModule, runWasiProcess } from './wasi-cas-runner.js'
import { WasiProcessInputMissingError, WasiProcessRejectedError } from './wasi-process-errors.js'
import { guardedCasOf } from './cas-fault-guard.js'

/** Complete explicit parameters of the canonical `wasi-proc-v2` derivation profile. */
export interface WasiProcessDerivationParams {
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly intentId: string
  readonly authorTimestampMs: number
  /** Slot -> named derivation input, or null for an initially empty page file. */
  readonly pageRoots: readonly (string | null)[]
}

/** Structured outcome, including unsuccessful exit codes. A trap has no outcome node. */
export interface WasiProcessResultNode {
  readonly format: 'chronolog-wasi-process-result/v1'
  readonly exitCode: number
  readonly stdoutRef: string
  readonly stderrRef: string
  readonly filesRef: string
  /** Opened handle -> committed MerklePageFile reference, not a byte-buffer snapshot. */
  readonly committedPageRoots: Readonly<Record<string, string>>
  readonly usage: UsageVector
}

const PARAM_KEYS = new Set(['args', 'env', 'intentId', 'authorTimestampMs', 'pageRoots'])
const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
const isCString = (value: unknown): value is string => typeof value === 'string' && !value.includes('\0')

export function processParams(value: unknown): WasiProcessDerivationParams {
  if (!isRecord(value) || Object.keys(value).length !== PARAM_KEYS.size || Object.keys(value).some(key => !PARAM_KEYS.has(key))) {
    throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_PARAMS_INVALID')
  }
  if (!Array.isArray(value.args) || !value.args.every(isCString) || (!isRecord(value.env) && !Array.isArray(value.env)) ||
      !isCString(value.intentId) || value.intentId.length === 0 || !Number.isSafeInteger(value.authorTimestampMs) ||
      (value.authorTimestampMs as number) < 0 || !Array.isArray(value.pageRoots) || value.pageRoots.length > 256 ||
      !value.pageRoots.every(name => name === null || (typeof name === 'string' && name.length > 0 && name !== 'files' && name !== 'stdin'))) {
    throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_PARAMS_INVALID')
  }
  // Ambiguous descriptor environments use sorted pairs: an ordinary map with the
  // sole key "$f" is otherwise ambiguous with the derivation codec's float.
  // Existing records with unambiguous environment maps remain readable.
  const entries = Array.isArray(value.env) ? value.env as unknown[] : Object.entries(value.env)
  const env = entries.map((entry): [string, string] => {
    if (!Array.isArray(entry) || entry.length !== 2 || !isCString(entry[0]) || entry[0].length === 0 || entry[0].includes('=') || !isCString(entry[1])) {
      throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_ENV_INVALID')
    }
    return [entry[0], entry[1]]
  })
  if (new Set(env.map(entry => entry[0])).size !== env.length) {
    throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_ENV_INVALID')
  }
  return {
    args: [...value.args] as string[], env: Object.fromEntries(env),
    intentId: value.intentId, authorTimestampMs: value.authorTimestampMs as number,
    pageRoots: [...value.pageRoots as readonly (string | null)[]],
  }
}

function resultEncoding(node: WasiProcessResultNode): { bytes: Uint8Array; links: readonly string[] } {
  const pageEntries = Object.entries(node.committedPageRoots).sort(compareEntryKeys)
  const usage = new Map<CborMapKey, CborValue>(USAGE_COUNTER_KINDS.map(key => [key, BigInt(node.usage[key])]))
  return {
    bytes: encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
      ['format', node.format], ['exitCode', BigInt(node.exitCode)],
      ['stdoutRef', node.stdoutRef], ['stderrRef', node.stderrRef], ['filesRef', node.filesRef],
      ['committedPageRoots', new Map<CborMapKey, CborValue>(pageEntries)], ['usage', usage],
    ])),
    links: [...new Set([node.stdoutRef, node.stderrRef, node.filesRef, ...pageEntries.map(([, ref]) => ref)].map(parseCasRef))].sort(),
  }
}

/** Decode canonical outcome metadata. Reading a node does not verify its computation. */
export function decodeWasiProcessResultNode(bytes: Uint8Array): WasiProcessResultNode {
  const decoded = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!(decoded instanceof Map) || decoded.size !== 7 || decoded.get('format') !== 'chronolog-wasi-process-result/v1') {
    throw new Error('WASI_PROCESS_RESULT_INVALID')
  }
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  const exit = map.get('exitCode'), pages = map.get('committedPageRoots'), usageMap = map.get('usage')
  const stdoutRef = map.get('stdoutRef'), stderrRef = map.get('stderrRef'), filesRef = map.get('filesRef')
  if (typeof exit !== 'bigint' || exit < -2_147_483_648n || exit > 2_147_483_647n ||
      typeof stdoutRef !== 'string' || typeof stderrRef !== 'string' || typeof filesRef !== 'string' ||
      !(pages instanceof Map) || !(usageMap instanceof Map) || usageMap.size !== USAGE_COUNTER_KINDS.length) {
    throw new Error('WASI_PROCESS_RESULT_INVALID')
  }
  for (const ref of [stdoutRef, stderrRef, filesRef]) parseCasRef(ref)
  const pageEntries: [string, string][] = []
  for (const [key, ref] of pages as ReadonlyMap<CborMapKey, CborValue>) {
    if (typeof key !== 'string' || !/^[1-9][0-9]*$/u.test(key) || !Number.isSafeInteger(Number(key)) || typeof ref !== 'string') {
      throw new Error('WASI_PROCESS_RESULT_INVALID')
    }
    parseCasRef(ref)
    pageEntries.push([key, ref])
  }
  const usage = Object.fromEntries(USAGE_COUNTER_KINDS.map(key => {
    const count = (usageMap as ReadonlyMap<CborMapKey, CborValue>).get(key)
    if (typeof count !== 'bigint' || count < 0n || count > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('WASI_PROCESS_RESULT_INVALID')
    return [key, Number(count)]
  })) as unknown as UsageVector
  const node: WasiProcessResultNode = {
    format: 'chronolog-wasi-process-result/v1', exitCode: Number(exit), stdoutRef, stderrRef, filesRef,
    committedPageRoots: Object.fromEntries(pageEntries), usage,
  }
  if (!equalBytes(bytes, resultEncoding(node).bytes)) throw new Error('WASI_PROCESS_RESULT_NONCANONICAL')
  return node
}

/** Read metadata and check its graph links. Use `verifyDerivationOutput` before trusting a claimed outcome. */
export async function readWasiProcessResultNode(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition = 'public',
): Promise<WasiProcessResultNode> {
  const hash = tryParseCasRef(refOrHash) ?? refOrHash
  const stored = await cas.get(hash, partition)
  if (stored === null) throw new Error(`WASI_PROCESS_RESULT_MISSING:${hash}`)
  const result = decodeWasiProcessResultNode(stored.bytes)
  const expectedLinks = resultEncoding(result).links
  if (stored.links.length !== expectedLinks.length || stored.links.some((link, index) => link !== expectedLinks[index])) {
    throw new Error('WASI_PROCESS_RESULT_LINKS_INVALID')
  }
  return result
}

export interface WasiProcessRunnerOptions {
  /** Optional consumer envelope check, after encoding but before publishing any staged artifacts. */
  readonly validateResult?: (result: WasiProcessResultNode) => void
}
const WASI_PROCESS_RUNNER_OPTIONS = optionKeys<WasiProcessRunnerOptions>()(['validateResult'])

/**
 * Canonical CAS -> CAS process runner. Register under `runners['wasi-proc-v2']`.
 *
 * The version fixes bytecode instrumentation, NaN handling, host fuel weights, stack limits,
 * clock/RNG rules and outcome encoding. A semantic change requires a new profile version.
 * This factory refuses v1; reproducing old v1 records requires their separately pinned runtime.
 * There are no ambient inputs, native jets, precompiled-module overrides, or external effects.
 * Input images (including hydrated page graphs) are bounded by `limits.maxMemoryBytes`;
 * the same limit independently clamps guest linear memory. Fuel exhaustion is an atomic
 * failed computation, never a successful continuation or an authorization to advance state.
 */
export function createWasiProcessRunner(options: WasiProcessRunnerOptions = {}): DerivationRunner {
  assertKnownOptions(options, WASI_PROCESS_RUNNER_OPTIONS, 'createWasiProcessRunner')
  const { validateResult } = options
  // Only modules compiled here enter this cache. Source identity, the memory clamp and this
  // factory's fixed profile identify a module; every execution still creates a fresh instance.
  const modules = new Map<string, { readonly module: Promise<WebAssembly.Module>; readonly sourceBytes: number }>()
  let cachedSourceBytes = 0
  const compiled = async (bytes: Uint8Array, hash: string, maxMemoryBytes: number): Promise<WebAssembly.Module> => {
    const key = `${hash}:${maxMemoryBytes}`
    const hit = modules.get(key)
    if (hit !== undefined) { modules.delete(key); modules.set(key, hit); return hit.module }
    const entry = { module: compileWasiProcessModule(bytes, { metering: 'bytecode', sovereign: true, maxMemoryBytes }), sourceBytes: bytes.byteLength }
    if (entry.sourceBytes <= 16 * 1024 * 1024) {
      modules.set(key, entry); cachedSourceBytes += entry.sourceBytes
      while (modules.size > 8 || cachedSourceBytes > 16 * 1024 * 1024) {
        const oldest = modules.entries().next().value!
        modules.delete(oldest[0]); cachedSourceBytes -= oldest[1].sourceBytes
      }
    }
    try { return await entry.module } catch (error) {
      if (modules.get(key) === entry) { modules.delete(key); cachedSourceBytes -= entry.sourceBytes }
      throw error
    }
  }
  return async (drv, resolvedInputs, suppliedCas, partition): Promise<string> => {
    // Distinguish storage faults from deterministic format/limit failures before the bounded
    // readers inspect them. A backend cannot turn its own exception text into a guest refusal.
    const cas = guardedCasOf(modules, suppliedCas, () => null)
    if (drv.profile !== 'wasi-proc-v2' || drv.verifiable !== true) throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_PROFILE_INVALID')
    const params = processParams(drv.params)
    const { maxMemoryBytes, maxFuel } = drv.limits
    if (!Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < 65_536 || !Number.isSafeInteger(maxFuel) || maxFuel <= 0) {
      throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_LIMITS_INVALID')
    }
    const fn = drv.fn
    const inputs = Object.fromEntries(Object.entries(resolvedInputs))
    if (Object.keys(inputs).length !== drv.inputs.length || drv.inputs.some(input =>
      !Object.hasOwn(inputs, input.name) || ('ref' in input && inputs[input.name] !== input.ref))) {
      throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_INPUT_BINDING_INVALID')
    }
    const pageNames = new Set(params.pageRoots.filter((name): name is string => name !== null))
    if (Object.keys(inputs).some(name => name !== 'files' && name !== 'stdin' && !pageNames.has(name)) ||
        [...pageNames].some(name => !Object.hasOwn(inputs, name))) throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_INPUTS_INVALID')
    for (const ref of Object.values(inputs)) parseCasRef(ref)

    let remaining = maxMemoryBytes
    const consume = (bytes: number): void => {
      if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > remaining) throw new WasiProcessRejectedError('wasi:input_limit', 'WASI_PROCESS_INPUT_LIMIT')
      remaining -= bytes
    }
    consume(utf8(params.intentId).byteLength)
    for (const arg of params.args) consume(utf8(arg).byteLength + 5)
    for (const [key, value] of Object.entries(params.env)) consume(utf8(`${key}=${value}`).byteLength + 5)
    const readPartition: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
    const loadBlob = async (ref: string, label: string): Promise<Uint8Array> => {
      const hash = parseCasRef(ref)
      let bytes: Uint8Array | null
      try { bytes = await readBlobDag(cas, hash, readPartition, { canonical: true, maxBytes: remaining }) } catch (error) {
        if (error instanceof Error && error.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED') throw new WasiProcessRejectedError('wasi:input_limit', 'WASI_PROCESS_INPUT_LIMIT', { cause: error })
        if (error instanceof Error && error.message === 'CAS_BLOB_CANONICAL_INVALID') throw new WasiProcessRejectedError('wasi:invalid_input', error.message, { cause: error })
        throw error
      }
      if (bytes === null) throw new WasiProcessInputMissingError(hash, label)
      consume(bytes.byteLength)
      return bytes
    }
    const wasmBytes = await loadBlob(fn, 'program')
    const stdin = Object.hasOwn(inputs, 'stdin') ? await loadBlob(inputs.stdin!, 'stdin') : new Uint8Array()
    const fileEntries: [string, Uint8Array][] = []
    if (Object.hasOwn(inputs, 'files')) {
      const treeNode = await cas.get(parseCasRef(inputs.files!), readPartition)
      if (treeNode === null) throw new WasiProcessInputMissingError(parseCasRef(inputs.files!), 'files')
      consume(treeNode.bytes.byteLength)
      const { tree, canonicalTree } = (() => {
        try {
          const tree = decodeTreeNode(treeNode.bytes)
          return { tree, canonicalTree: encodeTreeNode(tree) }
        } catch (error) {
          if (error instanceof CanonicalError || (error instanceof Error && /^(?:TREE_|CAS_PATH_INVALID:|CAS_REF_INVALID:)/u.test(error.message))) {
            throw new WasiProcessRejectedError('wasi:invalid_input', error.message, { cause: error })
          }
          throw error
        }
      })()
      if (!equalBytes(treeNode.bytes, canonicalTree.bytes) || treeNode.links.length !== canonicalTree.links.length ||
          treeNode.links.some((link, index) => link !== canonicalTree.links[index])) throw new WasiProcessRejectedError('wasi:invalid_input', 'WASI_PROCESS_FILES_TREE_INVALID')
      for (const [path, ref] of Object.entries(tree.entries).sort(compareEntryKeys)) {
        if (!isCString(path) || normalizePosixPath(path) !== path) throw new WasiProcessRejectedError('wasi:invalid_input', `WASI_PROCESS_PATH_INVALID:${path}`)
        consume(utf8(path).byteLength)
        fileEntries.push([path, await loadBlob(ref, path)])
      }
    }

    // Isolate staged page commits and keep input nodes resident independently of the caller's
    // LRU cache. Nothing from a failed guest execution is copied out of this overlay.
    const executionCas = guardedCasOf(modules, cas.createOverlay(), () => null)
    const batch = executionCas.beginBatch()
    try {
      const stagedRoots = new Set<string>()
      for (const name of pageNames) {
        const hash = parseCasRef(inputs[name]!)
        if (stagedRoots.has(hash)) continue
        stagedRoots.add(hash)
        try {
          const graph = await readMerklePageGraph(cas, hash, readPartition, { maxBytes: remaining })
          consume(graph.bytes)
          for (const node of graph.nodes) executionCas.putSync(node.bytes, node.links, partition)
        } catch (error) {
          if (error instanceof Error && error.message === 'MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED') throw new WasiProcessRejectedError('wasi:input_limit', 'WASI_PROCESS_INPUT_LIMIT', { cause: error })
          if (error instanceof Error && /^(?:MERKLE_PAGE_GRAPH_INVALID|MERKLE_PAGE_MANIFEST_INVALID)$/u.test(error.message)) throw new WasiProcessRejectedError('wasi:invalid_input', error.message, { cause: error })
          throw error
        }
      }
      const programHash = bytesToHex(sha256Sync(wasmBytes))
      const precompiledModule = await compiled(wasmBytes, programHash, maxMemoryBytes)
      const result = await runWasiProcess({
        wasmBytes, programHash, precompiledModule,
        args: params.args, env: params.env, stdin, files: Object.fromEntries(fileEntries),
        intentId: params.intentId, authorTimestampMs: params.authorTimestampMs,
        pageRoots: params.pageRoots.map(name => name === null ? null : inputs[name]!),
        cas: executionCas, casPartition: partition, maxMemoryBytes, maxFuel, maxHostBytes: maxMemoryBytes,
        sovereign: true, metering: 'bytecode', auditMode: true,
      })
      let outputRemaining = maxMemoryBytes
      const consumeOutput = (bytes: number): void => {
        if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > outputRemaining) throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_OUTPUT_LIMIT')
        outputRemaining -= bytes
      }
      // Bound artifact preparation before serializing blobs/trees. Per-blob reserves cover
      // the canonical chunk-tree metadata; page graphs are validated/accounted as typed DAGs.
      const reserveBlob = (bytes: Uint8Array): void => consumeOutput(bytes.byteLength + Math.max(1, Math.ceil(bytes.byteLength / 65_536)) * 128)
      consumeOutput(512)
      reserveBlob(result.stdout); reserveBlob(result.stderr)
      const outputFiles = Object.entries(result.files)
      // Files share one canonical tree node: an aggregate process allowance can exceed the
      // format's single-node bound. Count its exact CBOR size before serializing/publishing it.
      // Unsigned integers, text lengths and map lengths have identically sized CBOR headers.
      const headerBytes = (n: number): number => encodeCanonicalCbor(BigInt(n)).byteLength
      const refBytes = encodeCanonicalCbor(casRef('0'.repeat(64))).byteLength
      let treeBytes = encodeTreeNode({ format: 'chronolog-tree/v1', entries: {} }).bytes.byteLength - 1 + headerBytes(outputFiles.length)
      for (const [path, bytes] of outputFiles) {
        const pathBytes = utf8(path).byteLength
        treeBytes += headerBytes(pathBytes) + pathBytes + refBytes
        if (treeBytes > DEFAULT_CAS_MAX_CHUNK_BYTES) throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_OUTPUT_TREE_LIMIT')
        consumeOutput(pathBytes + 128)
        reserveBlob(bytes)
      }
      consumeOutput(Object.keys(result.committedPageRoots).length * 128)
      const outputRoots = new Set(Object.values(result.committedPageRoots))
      for (const hash of outputRoots) {
        try {
          const graph = await readMerklePageGraph(executionCas, hash, partition, { maxBytes: outputRemaining })
          consumeOutput(graph.bytes)
        } catch (error) {
          if (error instanceof Error && error.message === 'MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED') throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_OUTPUT_LIMIT', { cause: error })
          throw error
        }
      }
      const stdout = await putBlobDag(executionCas, result.stdout, partition)
      const stderr = await putBlobDag(executionCas, result.stderr, partition)
      const files = await putTreeDag(executionCas, result.files, partition)
      const filesNode = await executionCas.get(parseCasRef(files.ref), partition)
      if (filesNode === null) throw new Error('WASI_PROCESS_OUTPUT_FILES_MISSING')
      // The persisted CAS envelope is [payload, unique 32-byte links]. The default
      // cold-read limit includes only 64 KiB of envelope overhead; distinct files can
      // exceed it even when the tree payload fits. Check before copying any artifacts.
      const canonicalNodeBytes = (bytes: number, links: number): number =>
        1 + headerBytes(bytes) + bytes + headerBytes(links) + links * 34
      if (canonicalNodeBytes(filesNode.bytes.byteLength, filesNode.links.length) > DEFAULT_CAS_MAX_CHUNK_BYTES + 65_536) {
        throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_OUTPUT_TREE_LIMIT')
      }
      const outcome: WasiProcessResultNode = {
        format: 'chronolog-wasi-process-result/v1', exitCode: result.exitCode,
        stdoutRef: casRef(stdout.hash), stderrRef: casRef(stderr.hash), filesRef: files.ref,
        committedPageRoots: Object.fromEntries(Object.entries(result.committedPageRoots).map(([handle, root]) => [handle, casRef(root)])),
        usage: result.usage,
      }
      const encoded = resultEncoding(outcome)
      if (encoded.bytes.byteLength > DEFAULT_CAS_MAX_CHUNK_BYTES ||
          canonicalNodeBytes(encoded.bytes.byteLength, encoded.links.length) > DEFAULT_CAS_MAX_CHUNK_BYTES + 65_536) {
        throw new WasiProcessRejectedError('wasi:output_limit', 'WASI_PROCESS_OUTPUT_RESULT_LIMIT')
      }
      validateResult?.(outcome)
      const resultHash = await executionCas.put(encoded.bytes, encoded.links, partition)
      const published = new Set<string>()
      const publish = async (hash: string): Promise<void> => {
        if (published.has(hash)) return
        published.add(hash)
        const node = await executionCas.get(hash, partition)
        if (node === null) throw new Error(`WASI_PROCESS_OUTPUT_MISSING:${hash}`)
        for (const link of node.links) await publish(link)
        await cas.put(node.bytes, node.links, partition)
      }
      await publish(resultHash)
      return casRef(resultHash)
    } finally {
      executionCas.rollbackBatch(batch)
    }
  }
}
