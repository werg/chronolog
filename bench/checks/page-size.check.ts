/**
 * What a page loads of Chronolog at once (docs/PERFORMANCE.md, "What a page loads"): the code its tab
 * and its worker start with, bundled from the names a page imports. What only some pages need (the
 * standard programs' texts, the process runtime, the server's side of a log) loads when it is used.
 */
import { gzipSync } from 'node:zlib'
import { resolve } from 'node:path'
import { build } from 'esbuild'
import { expect, it } from 'vitest'
import { BUDGET } from './budgets.js'

const root = resolve(import.meta.dirname, '../..')

const PAGE: Readonly<Record<keyof typeof BUDGET.pageSize, Readonly<Record<string, readonly string[]>>>> = {
  tab: {
    browser: ['SessionError', 'bindApplicationSession', 'connectTabWorkerOwner', 'createTabWorkerIdentity', 'persistentStorageState', 'requestPersistentStorage', 'serveWorkerWebRtcConnections', 'wipeBrowserProfile'],
  },
  worker: {
    'log-service': ['ContentAddressedStore', 'DEFAULT_RECOVERY_DELAY_MS', 'DEFAULT_SETTLEMENT', 'LogApplicationSession', 'MemoryBytesStore', 'connectLogService', 'createLog', 'createLogIdentity', 'decodeLogWire',
      'delegationViewRoot', 'deviceSubjectOf', 'encodeLogWire', 'generateEpochKey', 'groupEpoch', 'notaryPolicy', 'parseDelegationViewEntries', 'perfCounters', 'sealGroupLockbox', 'seedStandardModules'],
    index: ['bytesToHex', 'createWrapKeyPair', 'deriveLogPrincipal', 'hexToBytes', 'pageRoleOf'],
    worker: ['isReducerWorkerScope', 'serveTabWorkerOwner'],
  },
}

/** Loads with its first use. */
const LATER = /\/(?:std\/text\/|wasi-proc|derivation-(?:table|job)\.ts|wasm-continuation|tree-check-wasm|log-service-runtime\.ts)/u

for (const [part, entries] of Object.entries(PAGE)) {
  it(`a page's ${part} starts with little code`, async () => {
    const { metafile, outputFiles } = await build({
      stdin: { contents: Object.entries(entries).map(([entry, names]) => `export { ${names.join(', ')} } from './packages/peer-session/src/${entry}.ts'`).join('\n'), resolveDir: root },
      tsconfig: resolve(root, 'tsconfig.base.json'), absWorkingDir: root, external: ['binaryen'], outdir: 'out', write: false, metafile: true, logLevel: 'error',
      bundle: true, splitting: true, minify: true, format: 'esm', platform: 'browser', target: 'es2022',
    })
    const first = new Set<string>()
    const add = (file: string): void => {
      if (first.has(file)) return
      first.add(file)
      for (const { kind, path, external } of metafile.outputs[file]!.imports) if (kind === 'import-statement' && external !== true) add(path)
    }
    add(Object.entries(metafile.outputs).find(([, output]) => output.entryPoint === '<stdin>')![0])
    const early = [...first].flatMap(file => Object.entries(metafile.outputs[file]!.inputs)).filter(([input, { bytesInOutput }]) => bytesInOutput > 1024 && LATER.test('/' + input)).map(([input]) => input)
    expect(early).toEqual([])
    const files = outputFiles.filter(file => [...first].some(name => file.path === resolve(root, name))).map(file => file.contents)
    expect(files).toHaveLength(first.size)
    const gzip = files.reduce((sum, bytes) => sum + gzipSync(bytes).length, 0)
    console.log(`page-size ${part}: ${files.reduce((sum, bytes) => sum + bytes.length, 0)} bytes, gzip ${gzip}`)
    expect(gzip).toBeLessThanOrEqual(BUDGET.pageSize[part as keyof typeof PAGE])
  })
}
