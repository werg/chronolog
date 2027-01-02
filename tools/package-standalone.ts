// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { buildStandalonePackage, REPO_ROOT, type BuildStandaloneResult, type StandalonePackageSpec } from './lib/package-builder.ts'
import { cargoNotices } from './lib/cargo-notices.ts'
import { STANDALONE_PACKAGES } from './lib/packages.ts'
import { UI_PACKAGE } from './lib/ui-package.ts'
import { HE_CARGO_MANIFEST, HE_LOGIC_CARGO_MANIFEST } from './lib/wasm-artifacts.ts'
import { execFileSync } from 'node:child_process'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

function runNode(cwd: string, code: string): string {
  return execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
}

export const STANDALONE_SPECS: Readonly<Record<string, StandalonePackageSpec>> = {
  protocol: {
    name: '@chronolog/protocol',
    slug: 'chronolog-protocol',
    description: 'Chronolog deterministic CBOR, ML-DSA-65 signing/verification, and wire codecs for genesis, operations, envelopes, and claims',
    repositoryDirectory: 'packages/protocol',
    workspacePackageJson: 'packages/protocol/package.json',
    readmePath: 'packages/protocol/README.md',
    entries: {
      index: 'packages/protocol/src/index.ts',
      primitives: 'packages/protocol/src/primitives.ts',
      'export-data': 'packages/protocol/src/export-data.ts',
      'branch-policy': 'packages/protocol/src/branch-policy.ts',
    },
    portableEntries: ['index', 'primitives', 'export-data', 'branch-policy'],
    keywords: ['chronolog', 'cbor', 'ml-dsa-65', 'post-quantum', 'protocol'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { generateSigningKeyPair, signMLDSA65, verifyMLDSA65, canonicalJson } from '@chronolog/protocol'
        import { mayWriteBranch } from '@chronolog/protocol/branch-policy'
        import { materializeExportData } from '@chronolog/protocol/export-data'
        assert.deepEqual([typeof mayWriteBranch, typeof materializeExportData], ['function', 'function'])
        const kp = await generateSigningKeyPair()
        const msg = new TextEncoder().encode(canonicalJson({ b: 2, a: 1 }))
        const sig = await signMLDSA65(kp.privateKey, msg)
        assert.equal(await verifyMLDSA65(kp.publicKey, msg, sig), true)
      `)
    },
  },

  crypto: {
    name: '@chronolog/crypto',
    slug: 'chronolog-crypto',
    description: 'Chronolog pure post-quantum ML-KEM-768 HPKE, epoch payload AEAD, Shamir secret sharing, and outbox sealing',
    repositoryDirectory: 'packages/crypto',
    workspacePackageJson: 'packages/crypto/package.json',
    readmePath: 'packages/crypto/README.md',
    entries: {
      index: 'packages/crypto/src/index.ts',
      standards: 'packages/crypto/src/standards.ts',
      shamir: 'packages/crypto/src/shamir.ts',
    },
    portableEntries: ['index', 'standards', 'shamir'],
    keywords: ['chronolog', 'ml-kem-768', 'hpke', 'post-quantum', 'crypto'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { generateMlKemKeyPair, hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
        import { splitSecret, combineShares } from '@chronolog/crypto/shamir'
        const kp = await generateMlKemKeyPair()
        const pt = new TextEncoder().encode('sovereign-secret')
        const info = new TextEncoder().encode('smoke')
        const aad = new TextEncoder().encode('aad')
        const sealed = await hpkeSealBase(kp.publicKey, pt, info, aad)
        const opened = await hpkeOpenBase(kp.secretKey, kp.publicKey, sealed.encapsulatedKey, sealed.ciphertext, info, aad)
        assert.equal(new TextDecoder().decode(opened), 'sovereign-secret')
        assert.deepEqual(combineShares(splitSecret(pt, 2, 3).slice(1)), pt)
      `)
    },
  },

  records: {
    name: '@chronolog/records',
    slug: 'chronolog-records',
    description: 'Chronolog Merkle-DAG ContentAddressedStore, BytesStore (Memory, Node SQLite, IndexedDB), CAS maps/blobs/trees/packages, and framed peer channels',
    repositoryDirectory: 'packages/records',
    workspacePackageJson: 'packages/records/package.json',
    readmePath: 'packages/records/README.md',
    entries: {
      index: 'packages/records/src/index.ts',
      native: 'packages/records/src/native.ts',
      'indexeddb-browser': 'packages/records/src/indexeddb-bytes-store.ts',
      'merkle-pages': 'packages/records/src/merkle-pages.ts',
    },
    portableEntries: ['index', 'indexeddb-browser', 'merkle-pages'],
    keywords: ['chronolog', 'cas', 'merkle-dag', 'storage', 'sqlite', 'indexeddb'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
        import { NativeBytesStore } from '@chronolog/records/native'
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const data = new TextEncoder().encode('hello merkle cas')
        const put = await putBlobDag(cas, data, 'public')
        const got = await readBlobDag(cas, put.hash, 'public')
        assert.equal(new TextDecoder().decode(got), 'hello merkle cas')
        assert.equal(typeof NativeBytesStore, 'function')
      `)
    },
  },

  prolly: {
    name: '@chronolog/prolly',
    slug: 'chronolog-prolly',
    description: 'History-independent, content-defined Prolly Merkle search trees with O(Δ) diffs',
    repositoryDirectory: 'packages/prolly',
    workspacePackageJson: 'packages/prolly/package.json',
    readmePath: 'packages/prolly/README.md',
    entries: {
      index: 'packages/prolly/src/index.ts',
      sync: 'packages/prolly/src/sync.ts',
    },
    portableEntries: ['index', 'sync'],
    keywords: ['chronolog', 'prolly-tree', 'merkle-search-tree'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import * as prolly from '@chronolog/prolly'
        import * as sync from '@chronolog/prolly/sync'
        assert.equal(typeof sync.mutateProllyTreeSync, 'function')
        assert.equal(typeof prolly.buildProllyTree, 'function')
      `)
    },
  },

  kernel: {
    name: '@chronolog/kernel',
    slug: 'chronolog-kernel',
    description: 'Chronolog sovereign kernel primitives: height-stratified settlement clocks, 3-layer fuel, and Negentropy reconciliation',
    repositoryDirectory: 'packages/kernel',
    workspacePackageJson: 'packages/kernel/package.json',
    readmePath: 'packages/kernel/README.md',
    entries: {
      index: 'packages/kernel/src/index.ts',
      negentropy: 'packages/kernel/src/negentropy.ts',
    },
    portableEntries: ['index', 'negentropy'],
    keywords: ['chronolog', 'negentropy', 'fuel', 'crdt', 'wasm'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { SovereignFuelMeter, DEFAULT_COST_SCHEDULE } from '@chronolog/kernel'
        import { NegentropyReconciler } from '@chronolog/kernel/negentropy'
        assert.equal(typeof NegentropyReconciler, 'function')
        const meter = new SovereignFuelMeter({ budget: 1000, schedule: DEFAULT_COST_SCHEDULE })
        assert.equal(meter.remaining, 1000)
      `)
    },
  },

  'sqlite-cas': {
    name: 'chronolog-db',
    slug: 'chronolog-db',
    description: 'Deterministic Merkle-paged SQLite + FTS5 + sqlite-vec WebAssembly database over content-addressed storage with zero native builds',
    repositoryDirectory: 'packages/sqlite-cas',
    workspacePackageJson: 'packages/sqlite-cas/package.json',
    readmePath: 'packages/sqlite-cas/README.md',
    entries: {
      index: 'packages/sqlite-cas/src/index.ts',
    },
    portableEntries: ['index'],
    assets: [
      { src: 'packages/sqlite-cas/wasm/sqlite-cas.wasm', dest: 'wasm/sqlite-cas.wasm' },
      { src: 'packages/sqlite-cas/wasm/manifest.json', dest: 'wasm/manifest.json' },
    ],
    extraExports: {
      './sqlite-cas.wasm': './wasm/sqlite-cas.wasm',
      './sqlite-cas-manifest.json': './wasm/manifest.json',
    },
    extraInputs: [
      'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT',
      'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE',
    ],
    async extraNotices(root) {
      return '\nsqlite-vec v0.1.9 (MIT OR Apache-2.0)\n'
        + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT'), 'utf8')
        + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE'), 'utf8')
    },
    keywords: ['chronolog', 'sqlite', 'wasm', 'fts5', 'sqlite-vec', 'merkle-dag'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { readFile } from 'node:fs/promises'
        import { createSqliteCasDriver } from 'chronolog-db'
        const driver = await createSqliteCasDriver()
        assert.ok(driver.builtinId.startsWith('cas:sha256-'))
        // Fuel from the materializer's fuel subpath alone: no sandbox, compiler or standard programs
        const source = await readFile(new URL(import.meta.resolve('chronolog-db')), 'utf8')
        for (const heavy of ['QuickJsSandbox', 'compileWasmContinuation', 'STANDARD_MODULE_IMPORTS']) assert.ok(!source.includes(heavy), heavy)
      `)
    },
  },

  materializer: {
    name: '@chronolog/materializer',
    slug: 'chronolog-materializer',
    description: 'Chronolog QuickJS-NG and pure-WASM deterministic sandboxes, standard reducer modules, and verifiable derivations',
    repositoryDirectory: 'packages/materializer',
    workspacePackageJson: 'packages/materializer/package.json',
    readmePath: 'packages/materializer/README.md',
    entries: {
      index: 'packages/materializer/src/index.ts',
      'std-modules': 'packages/materializer/src/std-modules.ts',
      'reducer-types': 'packages/materializer/src/reducer-types.ts',
      'reducer-host': 'packages/materializer/src/reducer-host.ts',
      'quickjs-interpreter': 'packages/materializer/src/quickjs-interpreter.ts',
      'protocol-engine': 'packages/materializer/src/protocol-engine.ts',
      'protocol-wasi': 'packages/materializer/src/protocol-wasi.ts',
      'protocol-artifacts': 'packages/materializer/src/protocol-artifacts.generated.ts',
      fuel: 'packages/materializer/src/fuel.ts',
      'sqlite-driver': 'packages/materializer/src/sqlite-driver.ts',
      // For Node: the Wasm-native prover as a program of this machine
      'native-prover': 'packages/materializer/src/native-process-prover.ts',
    },
    portableEntries: ['index', 'std-modules', 'reducer-types', 'reducer-host', 'quickjs-interpreter', 'protocol-engine', 'protocol-wasi', 'protocol-artifacts', 'fuel', 'sqlite-driver'],
    externals: ['quickjs-emscripten-core'],
    // The stoppable-build compiler loads binaryen when a run first compiles; nothing else reaches it.
    dynamicExternals: ['binaryen'],
    allowedTypeImports: ['quickjs-emscripten-core', 'binaryen'],
    dependencies: {
      'quickjs-emscripten-core': '0.32.0',
      binaryen: '123.0.0',
    },
    assets: [
      { src: 'packages/materializer/reducer-env.d.ts', dest: 'reducer-env.d.ts' },
      // The Raft/Malachite step reactor: read and compiled only by createWasiProtocolEngine.
      { src: 'packages/materializer/wasm/engine.wasm', dest: 'wasm/engine.wasm' },
      { src: 'packages/materializer/wasm/quickjs.wasm', dest: 'wasm/quickjs.wasm' },
      { src: 'packages/materializer/assets/wasm-passes.wasm', dest: 'assets/wasm-passes.wasm' },
      { src: 'packages/materializer/assets/wasm-native-checker-metered.wasm', dest: 'assets/wasm-native-checker-metered.wasm' },
    ],
    extraExports: {
      './reducer-env': { types: './reducer-env.d.ts' },
      './engine.wasm': './wasm/engine.wasm',
      './quickjs.wasm': './wasm/quickjs.wasm',
      './wasm-passes.wasm': './assets/wasm-passes.wasm',
      './wasm-native-checker-metered.wasm': './assets/wasm-native-checker-metered.wasm',
    },
    extraInputs: ['protocols/Cargo.toml', 'protocols/Cargo.lock', 'protocols/abi/Cargo.toml', 'tools/lib/cargo-notices.ts'],
    async extraNotices(root) {
      return '\n' + await readFile(join(root, 'packages/materializer/quickjs/LICENSE'), 'utf8') + '\n' + await cargoNotices(root, 'protocols/Cargo.toml', 'wasm32-wasip1')
    },
    keywords: ['chronolog', 'quickjs', 'wasm', 'deterministic', 'sandbox', 'reducers'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { readFile } from 'node:fs/promises'
        import { compileDeepCalls, QuickJsSandbox } from '@chronolog/materializer'
        import { STANDARD_MODULE_IMPORTS, standardProgramSource } from '@chronolog/materializer/std-modules'
        import { typedReducer } from '@chronolog/materializer/reducer-types'
        import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
        import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
        import { FuelExhaustedError, FuelMeter, HOST_BYTES_PER_FUEL } from '@chronolog/materializer/fuel'
        import { proveWasmNativeWith } from '@chronolog/materializer/native-prover'
        assert.equal(typeof proveWasmNativeWith, 'function')
        assert.equal(typeof QuickJsSandbox, 'function')
        const meter = new FuelMeter(2)
        meter.charge(2)
        assert.throws(() => meter.charge(1), FuelExhaustedError)
        assert.equal(HOST_BYTES_PER_FUEL, 32 * 1024)
        // Its binaryen is a dependency loaded only here, on first use.
        assert.deepEqual([...(await compileDeepCalls(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))).bytes.subarray(0, 4)], [0, 97, 115, 109])
        assert.ok(Object.hasOwn(STANDARD_MODULE_IMPORTS, 'chronolog/reducer'))
        assert.match(await standardProgramSource('chronolog/reducer'), /^\\/\\/ chronolog\\/reducer release /)
        assert.ok(!(await readFile(new URL(import.meta.resolve('@chronolog/materializer/std-modules')), 'utf8')).includes('release 1 '), 'the texts load on demand')
        const r = typedReducer({ reduce(s, tx) { return { ok: true, state: (s ?? 0) + tx.payload } } })
        assert.equal(typeof r.reduce, 'function')
        const bytes = await readFile(new URL(import.meta.resolve('@chronolog/materializer/engine.wasm')))
        for (const manifest of Object.values(PROTOCOL_ENGINE_MANIFESTS)) {
          const engine = await createWasiProtocolEngine({ bytes, manifest })
          assert.equal(engine.artifact.target, 'wasm32-wasip1-step')
        }
      `)
    },
  },

  derivations: {
    name: '@chronolog/derivations',
    slug: 'chronolog-derivations',
    description: 'Chronolog signed derivation claims, challenges, sanctions, and disclosure-scoped clean-fork SQLite-CAS reconstruction',
    repositoryDirectory: 'packages/derivations',
    workspacePackageJson: 'packages/derivations/package.json',
    readmePath: 'packages/derivations/README.md',
    entries: {
      index: 'packages/derivations/src/index.ts',
      'clean-fork': 'packages/derivations/src/clean-fork.ts',
      runs: 'packages/derivations/src/runs.ts',
      modes: 'packages/derivations/src/modes.ts',
      standing: 'packages/derivations/src/standing/index.ts',
      split: 'packages/derivations/src/split/index.ts',
      'split/worker': 'packages/derivations/src/split/worker.ts',
    },
    portableEntries: ['index', 'clean-fork', 'runs', 'modes', 'standing', 'split', 'split/worker'],
    assets: [
      { src: 'packages/derivations/wasm/runs.wasm', dest: 'wasm/runs.wasm' },
      { src: 'packages/derivations/wasm/runs.manifest.json', dest: 'wasm/runs.manifest.json' },
      { src: 'packages/derivations/wasm/engine.wasm', dest: 'wasm/engine.wasm' },
      { src: 'packages/derivations/wasm/engine.manifest.json', dest: 'wasm/engine.manifest.json' },
      { src: 'packages/derivations/wasm/groups.wasm', dest: 'wasm/groups.wasm' },
      { src: 'packages/derivations/wasm/groups.manifest.json', dest: 'wasm/groups.manifest.json' },
      { src: 'packages/derivations/wasm/tasks.wasm', dest: 'wasm/tasks.wasm' },
      { src: 'packages/derivations/wasm/tasks.manifest.json', dest: 'wasm/tasks.manifest.json' },
      { src: 'packages/derivations/wasm/secret-compiler.wasm', dest: 'wasm/secret-compiler.wasm' },
      { src: 'packages/derivations/wasm/secret-programs.wasm', dest: 'wasm/secret-programs.wasm' },
      { src: 'packages/derivations/wasm/secret.manifest.json', dest: 'wasm/secret.manifest.json' },
    ],
    extraExports: {
      './runs.wasm': './wasm/runs.wasm', './engine.wasm': './wasm/engine.wasm', './groups.wasm': './wasm/groups.wasm', './tasks.wasm': './wasm/tasks.wasm',
      './secret-compiler.wasm': './wasm/secret-compiler.wasm', './secret-programs.wasm': './wasm/secret-programs.wasm',
    },
    extraInputs: [
      'rust/private/Cargo.toml', 'rust/private/Cargo.lock', ...['runs', 'engine', 'shares', 'draw', 'groups-program', 'standing', 'tasks-program'].map(crate => `rust/private/${crate}/Cargo.toml`), 'rust/core/Cargo.toml', 'rust/core/tree/Cargo.toml',
      'rust/secret/Cargo.toml', 'rust/secret/Cargo.lock', ...['wires', 'compiler', 'source', 'programs'].map(crate => `rust/secret/${crate}/Cargo.toml`),
      'proofs/system/Cargo.toml', ...['core', 'compiler', 'run-statement'].map(crate => `proofs/system/${crate}/Cargo.toml`),
    ],
    // These have crates of others in them: SHA-256, and what reads WebAssembly
    extraNotices: async root => (await Promise.all([
      cargoNotices(root, 'rust/private/engine/Cargo.toml', 'wasm32-unknown-unknown'),
      cargoNotices(root, 'rust/private/groups-program/Cargo.toml', 'wasm32-unknown-unknown'),
      cargoNotices(root, 'rust/private/tasks-program/Cargo.toml', 'wasm32-unknown-unknown'),
      cargoNotices(root, 'rust/secret/compiler/Cargo.toml', 'wasm32-wasip1'),
    ])).join('\n'),
    keywords: ['chronolog', 'derivations', 'attestations', 'clean-fork', 'sqlite'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { evaluateClaims } from '@chronolog/derivations'
        import { reconstructCleanForkDb } from '@chronolog/derivations/clean-fork'
        import { readFile } from 'node:fs/promises'
        import { readRuns, useRunsModule } from '@chronolog/derivations/modes'
        import { standingTask } from '@chronolog/derivations/standing'
        assert.equal(typeof evaluateClaims, 'function')
        assert.equal(typeof reconstructCleanForkDb, 'function')
        assert.equal(typeof standingTask, 'function')
        const runs = { mode: 'trusted', executor: 'a'.repeat(64) }
        assert.deepEqual(readRuns(runs), runs)
        useRunsModule(new WebAssembly.Module(await readFile(new URL(import.meta.resolve('@chronolog/derivations/runs.wasm')))))
        assert.deepEqual(readRuns(runs), runs)
        import { Worker } from 'node:worker_threads'
        import { splitEngine, workerEngine } from '@chronolog/derivations/split'
        for (const [name, from, has] of [['groups', ['state'], 'call'], ['tasks', ['state'], 'call'], ['secret-compiler', ['wasi_snapshot_preview1'], '_start'], ['secret-programs', [], 'second_price']]) {
          const module = new WebAssembly.Module(await readFile(new URL(import.meta.resolve('@chronolog/derivations/' + name + '.wasm'))))
          assert.deepEqual([...new Set(WebAssembly.Module.imports(module).map(i => i.module))], from)
          assert.ok(WebAssembly.Module.exports(module).some(e => e.name === has))
        }
        // One word of 64 bits, given back as it came
        const circuit = Uint8Array.of(...Buffer.from('clgmix01'), 1, 64, 0, 1, 64, 1, 0)
        const here = await splitEngine(new WebAssembly.Module(await readFile(new URL(import.meta.resolve('@chronolog/derivations/engine.wasm')))))
        // Not with the flags of this script, which a worker would inherit
        const worker = new Worker(new URL(import.meta.resolve('@chronolog/derivations/split/worker')), { execArgv: [] })
        assert.deepEqual(await workerEngine(worker).cost(circuit), await here.cost(circuit))
        await worker.terminate()
      `)
    },
  },

  ui: UI_PACKAGE,

  he: {
    name: '@chronolog/he',
    slug: 'chronolog-he',
    description: 'Computing on encrypted data on Chronolog: sealed entries, ungrindable epoch beacons, threshold keys without a trusted dealer, and the duties of a keyholder',
    repositoryDirectory: 'packages/he',
    workspacePackageJson: 'packages/he/package.json',
    readmePath: 'packages/he/README.md',
    entries: {
      index: 'packages/he/src/index.ts',
      beacon: 'packages/he/src/beacon.ts',
      state: 'packages/he/src/state.ts',
    },
    portableEntries: ['index', 'beacon', 'state'],
    assets: [
      { src: 'packages/he/wasm/he.wasm', dest: 'wasm/he.wasm' },
      { src: 'packages/he/wasm/he.manifest.json', dest: 'wasm/he.manifest.json' },
      { src: 'packages/he/wasm/logic.wasm', dest: 'wasm/logic.wasm' },
      { src: 'packages/he/wasm/logic.manifest.json', dest: 'wasm/logic.manifest.json' },
      { src: 'packages/he/wasm/match.wasm', dest: 'wasm/match.wasm' },
      { src: 'packages/he/wasm/match.manifest.json', dest: 'wasm/match.manifest.json' },
    ],
    extraExports: {
      './he.wasm': './wasm/he.wasm',
      './he.manifest.json': './wasm/he.manifest.json',
      './logic.wasm': './wasm/logic.wasm',
      './match.wasm': './wasm/match.wasm',
    },
    extraInputs: [
      HE_CARGO_MANIFEST, HE_CARGO_MANIFEST.replace(/toml$/u, 'lock'), HE_LOGIC_CARGO_MANIFEST, HE_LOGIC_CARGO_MANIFEST.replace(/toml$/u, 'lock'), 'rust/he/match-program/Cargo.toml', 'rust/he/match-program/Cargo.lock', 'rust/core/tree/Cargo.toml', 'tools/lib/cargo-notices.ts',
    ],
    extraNotices: async root => (await Promise.all([HE_CARGO_MANIFEST, HE_LOGIC_CARGO_MANIFEST, 'rust/he/match-program/Cargo.toml'].map(manifest => cargoNotices(root, manifest, 'wasm32-unknown-unknown')))).join('\n'),
    keywords: ['chronolog', 'homomorphic-encryption', 'bgv', 'threshold', 'beacon', 'randomness', 'post-quantum', 'wasm'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { readFile } from 'node:fs/promises'
        import { fileURLToPath } from 'node:url'
        import { HE_WASM_SHA256, loadHe } from '@chronolog/he'
        import { beaconLabel, deriveBeacon, HE_CRYPTO_REVIEW_STATUS, HeBeaconError } from '@chronolog/he/beacon'
        import { HeState, StateMovedError } from '@chronolog/he/state'
        assert.equal(HE_CRYPTO_REVIEW_STATUS.reviewed, false)
        assert.equal(typeof HeState, 'function')
        assert.equal(typeof StateMovedError, 'function')
        assert.equal(typeof HeBeaconError, 'function')
        const manifest = JSON.parse(await readFile(fileURLToPath(import.meta.resolve('@chronolog/he/he.manifest.json')), 'utf8'))
        assert.equal(manifest.wasmSha256, HE_WASM_SHA256)
        const d = new Uint8Array(32).fill(1), e = new Uint8Array(32).fill(2), l = new Uint8Array(32).fill(3), o = new Uint8Array(32).fill(4)
        assert.deepEqual(deriveBeacon(d, e, l, o), deriveBeacon(d, e, l, o))
        assert.equal(beaconLabel(d, 1n).length, 32)
        // Lightweight subpaths must stay free of the 963 KB embedded he.wasm payload
        for (const sub of ['@chronolog/he/beacon', '@chronolog/he/state']) {
          const src = await readFile(new URL(import.meta.resolve(sub)), 'utf8')
          assert.ok(!src.includes(HE_WASM_SHA256), sub + ' should not bundle he.wasm')
        }
        const given = new WebAssembly.Module(await readFile(fileURLToPath(import.meta.resolve('@chronolog/he/he.wasm'))))
        for (const he of [await loadHe(), await loadHe(given)]) {
          const { secretKey, publicKey } = he.keygen({ set: 'B12' })
          const { values } = he.decrypt(secretKey, he.mulPlain(he.encrypt(publicKey, Int32Array.of(3, -4)), Int32Array.of(2)))
          assert.deepEqual([...values.slice(0, 3)], [6n, -8n, 0n])
        }
      `)
    },
  },

  relay: {
    name: '@chronolog/relay',
    slug: 'chronolog-relay',
    description: "Hides a client's network address from a log service or executor: Oblivious HTTP with ML-KEM-768, relay chains and Tor",
    repositoryDirectory: 'packages/relay',
    workspacePackageJson: 'packages/relay/package.json',
    readmePath: 'packages/relay/README.md',
    entries: {
      index: 'packages/relay/src/index.ts',
      relay: 'packages/relay/src/relay.ts',
      socks: 'packages/relay/src/socks.ts',
    },
    portableEntries: ['index', 'relay'],
    keywords: ['chronolog', 'oblivious-http', 'ml-kem-768', 'relay', 'tor', 'privacy'],
    async smokeTest(dir) {
      runNode(dir, `
        import assert from 'node:assert/strict'
        import { createRelayClient, defaultPath } from '@chronolog/relay'
        import { createRelay } from '@chronolog/relay/relay'
        import { socks5Transport } from '@chronolog/relay/socks'
        assert.deepEqual([typeof createRelayClient, typeof socks5Transport], ['function', 'function'])
        assert.deepEqual(defaultPath([{ id: 'a', operator: 'a', url: 'https://a.example/' }]).relays, ['a'])
        const relay = createRelay({ gateways: [], address: () => null })
        assert.equal((await relay(new Request('https://a.example/?gateway=x', { method: 'POST' }))).status, 404)
      `)
    },
  },
}

const isMain = process.argv[1] !== undefined && join(process.argv[1]) === join(import.meta.filename)
if (isMain) {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      all: { type: 'boolean', default: false },
      output: { type: 'string' },
      release: { type: 'boolean', default: false },
      'allow-dirty': { type: 'boolean', default: false },
      'no-smoke': { type: 'boolean', default: false },
    },
  })

  const targets = values.all
    ? STANDALONE_PACKAGES.map(pkg => pkg.id)
    : positionals

  if (targets.length === 0) {
    process.stderr.write(`Usage: node tools/package-standalone.ts [--all | ${Object.keys(STANDALONE_SPECS).join(' ')}] [--release] [--allow-dirty] [--no-smoke] [--output <dir>]\n`)
    process.exit(1)
  }

  const results: BuildStandaloneResult[] = []
  for (const name of targets) {
    const spec = STANDALONE_SPECS[name]
    if (!spec) {
      throw new Error(`UNKNOWN_STANDALONE_PACKAGE:${name} (available: ${Object.keys(STANDALONE_SPECS).join(', ')})`)
    }
    const outDir = values.output !== undefined
      ? (targets.length > 1 ? join(values.output, name) : values.output)
      : join(REPO_ROOT, 'artifacts', name)
    const res = await buildStandalonePackage(spec, {
      output: outDir,
      release: values.release,
      allowDirty: values['allow-dirty'],
      smoke: !values['no-smoke'],
    })
    results.push(res)
    // Persist machine-readable manifest beside each artifact for CI publishing
    await writeFile(join(outDir, 'artifact.json'), `${JSON.stringify(res, null, 2)}\n`)
  }
  process.stdout.write(`${JSON.stringify(targets.length === 1 ? results[0] : results, null, 2)}\n`)
}
