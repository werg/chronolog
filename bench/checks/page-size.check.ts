/**
 * What a page loads of Chronolog at once (docs/PERFORMANCE.md, "What a page loads"): the code its tab
 * and its worker start with, bundled from the names a page imports. What only some pages need (the
 * standard programs' texts, the process runtime, the server's side of a log) loads when it is used.
 */
import { gzipSync } from 'node:zlib'
import { resolve } from 'node:path'
import { build } from 'esbuild'
import { expect, it } from 'vitest'
import { SHORTENED_NAMES } from '../../tools/lib/session-entries.ts'
import { BUDGET } from './budgets.js'

const root = resolve(import.meta.dirname, '../..')

const PAGE: Readonly<Record<'tab' | 'worker', Readonly<Record<string, readonly string[]>>>> = {
  tab: {
    browser: ['SessionError', 'bindApplicationSession', 'connectTabWorkerOwner', 'createTabWorkerIdentity', 'persistentStorageState', 'requestPersistentStorage', 'serveWorkerWebRtcConnections', 'wipeBrowserProfile'],
  },
  worker: {
    'log-service': ['ContentAddressedStore', 'DEFAULT_RECOVERY_DELAY_MS', 'DEFAULT_SETTLEMENT', 'LogApplicationSession', 'MemoryBytesStore', 'connectLogService', 'createLog', 'createLogIdentity', 'decodeLogWire',
      'deviceSubjectOf', 'encodeLogWire', 'generateEpochKey', 'groupEpoch', 'notaryPolicy', 'perfCounters', 'sealGroupLockbox', 'seedStandardModules'],
    index: ['bytesToHex', 'createWrapKeyPair', 'deriveLogPrincipal', 'hexToBytes', 'pageRoleOf'],
    worker: ['isReducerWorkerScope', 'serveTabWorkerOwner'],
  },
}

/** Loads with its first use. */
const LATER = /\/(?:std\/text\/|authority-(?:decides|refusals|trials)\.ts|log-application-(?:why|host-faults)\.ts|pinned-wasm-compile\.ts|wasm-instrumentation\.ts|wasm-passes(?:-wasm)?\.ts|wasi-proc|derivation-(?:table|job)\.ts|wasm-continuation|tree-check-wasm|log-service-runtime\.ts|sequence-runtime\.ts|log-session-lane\.ts|ordered-rules\.ts|log-service-handler\.ts|source-rules\.ts|quickjs-sandbox|quickjs-emscripten-core|merkle-pages\.ts|log-session-recovery\.ts|protocol-step-journal\.ts|sequence-member\.ts|entry-trials\.ts|introduced-topics\.ts|log-session-(?:authoring|checkpoints|closings|ordering|together|trials|places|presence|tags)\.ts|log-content-probe\.ts|own-votes\.ts|authority-history\.ts|place-(?:histories|voter)\.ts|agreement\.ts|session-approvals\.ts|log-approver\.ts|approver-port\.ts|log-recovery\.ts|log-entrance\.ts|short-number\.ts|(?:past-reads|show-(?:rows|outcomes)|shared-branch|branch-history|early-word|seats-between-logs)\.ts|device-(?:acts|number)\.ts|log-peer-(?:mesh|facts)\.ts|log-host-choice\.ts|log-host-list\.ts|sql-join\.ts|outbox-courier\.ts|log-refs\.ts|domain-exports\.ts|content(?:-mirror|-pull)?\.ts|seats-witness\.ts|export-data\.ts|log-builtin-hints\.ts|prolly\/src\/sync\.ts|negentropy\.ts|shamir\.ts|log-copies\.ts|idle-prefetch-run\.ts|binding-migration\.ts|wasi-run-(?:lane|serve)\.ts|content-fetch\.ts|log-history\.ts|log-drafts\.ts|log-session-family\.ts)/u
/** What a session loads as it opens, side by side (`LogApplicationSession.open`): it is on no first list, and still comes before the page's first program call. */
const ON_OPEN = ['packages/materializer/src/reducer-host-local.ts', 'packages/peer-session/src/log-builtin-hints.ts']

for (const [part, entries] of Object.entries(PAGE)) {
  it(`a page's ${part} starts with little code`, async () => {
    const { metafile, outputFiles } = await build({
      stdin: { contents: Object.entries(entries).map(([entry, names]) => `export { ${names.join(', ')} } from './packages/peer-session/src/${entry}.ts'`).join('\n'), resolveDir: root },
      tsconfig: resolve(root, 'tsconfig.base.json'), absWorkingDir: root, external: ['binaryen'], outdir: 'out', write: false, metafile: true, logLevel: 'error',
      bundle: true, splitting: true, minify: true, format: 'esm', platform: 'browser', target: 'es2022',
      // As the package is built
      mangleProps: SHORTENED_NAMES,
    })
    const add = (files: Set<string>, file: string): Set<string> => {
      if (files.has(file)) return files
      files.add(file)
      for (const { kind, path, external } of metafile.outputs[file]!.imports) if (kind === 'import-statement' && external !== true) add(files, path)
      return files
    }
    const outputOf = (entryPoint: string): string => {
      const found = Object.entries(metafile.outputs).find(([, output]) => output.entryPoint === entryPoint)?.[0]
      if (found === undefined) throw new Error(`Nothing loads ${entryPoint} on its own`)
      return found
    }
    const first = add(new Set(), outputOf('<stdin>'))
    const early = [...first].flatMap(file => Object.entries(metafile.outputs[file]!.inputs)).filter(([input, { bytesInOutput }]) => bytesInOutput > 1024 && LATER.test('/' + input)).map(([input]) => input)
    expect(early).toEqual([])
    const within = (what: keyof typeof BUDGET.pageSize, names: ReadonlySet<string>): void => {
      const files = outputFiles.filter(file => [...names].some(name => file.path === resolve(root, name))).map(file => file.contents)
      expect(files).toHaveLength(names.size)
      const gzip = files.reduce((sum, bytes) => sum + gzipSync(bytes).length, 0)
      console.log(`page-size ${what}: ${files.reduce((sum, bytes) => sum + bytes.length, 0)} bytes, gzip ${gzip}`)
      expect.soft(gzip, what).toBeLessThanOrEqual(BUDGET.pageSize[what])
    }
    within(part as keyof typeof PAGE, first)
    if (part === 'worker') within('open', ON_OPEN.reduce((files, entry) => add(files, outputOf(entry)), new Set(first)))
  })
}
