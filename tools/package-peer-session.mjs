// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs';
import { bundledNpmNotices } from './lib/bundled-notices.mjs';
import { cargoNotices } from './lib/cargo-notices.mjs';
import { execNpmSync } from './lib/npm-cli.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { builtinModules } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { URL } from 'node:url';
import { parseArgs } from 'node:util';

import { build } from 'esbuild';
import ts from 'typescript';

const root = resolve(import.meta.dirname, '..');
const nodeBuiltinSet = new Set(builtinModules.flatMap(name => name.startsWith('node:') ? [name, name.slice(5)] : [name, `node:${name}`]));
const { values } = parseArgs({
  options: {
    output: { type: 'string', default: 'artifacts/peer-session' },
    release: { type: 'boolean', default: false },
    'allow-dirty': { type: 'boolean', default: false },
    'no-native-rtc': { type: 'boolean', default: false },
  },
});
const output = resolve(values.output), packageRoot = join(output, 'package');
const nativeRtc = !values['no-native-rtc'];
if (values.release && (!nativeRtc || values['allow-dirty'])) throw new Error('Release archives require the clean universal profile');
const source = git(['rev-parse', 'HEAD']).trim(), sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim();

const sessionDir = join(root, 'packages/peer-session');
const manifest = JSON.parse(await readFile(join(sessionDir, 'package.json'), 'utf8'));
// Keep the public name and its actual implementation together, including renamed log modules.
// Build browser main-thread entries (`./browser`, `./live-view`, `./passkey`) each as one file, so
// browser main threads never inherit shared chunks from worker/Node entries (`index`, `kernel`,
// `worker`) that run in a separate realm and would otherwise defeat tree-shaking. `./browser` takes the live
// view from `./live-view`'s file: a page that uses both holds it once.
const portableEntries = Object.fromEntries(Object.entries(manifest.exports)
  .filter(([name, path]) => name !== './webrtc-native' && typeof path === 'string' && path.endsWith('.ts') && !path.endsWith('.d.ts'))
  .map(([name, path]) => [name === '.' ? 'index' : name.slice(2), join(sessionDir, path)]));
// `./live-view` is for pages that show a session of their own and need nothing else of `./browser`,
// `./passkey` for any page, also one without a log.
const browserThreadNames = new Set(['browser', 'live-view', 'passkey']);
const splitPortableEntries = Object.fromEntries(Object.entries(portableEntries).filter(([name]) => !browserThreadNames.has(name)));
const browserThreadEntries = Object.fromEntries(Object.entries(portableEntries).filter(([name]) => browserThreadNames.has(name)));

const entries = {
  ...portableEntries,
  ...(nativeRtc ? { 'webrtc-native': join(root, 'packages/peer-session/src/webrtc-native.ts') } : {}),
};

const pureExternals = [
  'node:*',
  'module',
  'quickjs-emscripten-core',
  '@jitl/quickjs-ng-wasmfile-release-sync',
  // The resumable compiler loads it on first use.
  'binaryen',
];

const LIVE_VIEW = './live-view.mjs';
/** @type {import('esbuild').Plugin} */
const liveViewFile = {
  name: 'live-view-file',
  setup(b) {
    b.onResolve({ filter: /^\.\/live-view\.js$/ }, args => args.kind === 'entry-point' ? undefined : { path: LIVE_VIEW, external: true, sideEffects: false });
  },
};

const [bundled, browserBundled] = await Promise.all([
  build({
    entryPoints: splitPortableEntries,
    outdir: packageRoot,
    write: false,
    bundle: true,
    splitting: true,
    platform: 'neutral',
    conditions: ['import', 'default'],
    mainFields: ['module', 'main'],
    format: 'esm',
    target: 'es2022',
    legalComments: 'inline',
    metafile: true,
    absWorkingDir: root,
    external: pureExternals,
    outExtension: { '.js': '.mjs' },
    chunkNames: 'chunks/[name]-[hash]',
  }),
  Object.keys(browserThreadEntries).length > 0
    ? build({
        entryPoints: browserThreadEntries,
        outdir: packageRoot,
        write: false,
        bundle: true,
        splitting: false,
        platform: 'neutral',
        conditions: ['import', 'default'],
        mainFields: ['module', 'main'],
        format: 'esm',
        target: 'es2022',
        legalComments: 'inline',
        metafile: true,
        absWorkingDir: root,
        external: pureExternals,
        outExtension: { '.js': '.mjs' },
        chunkNames: 'chunks/browser-[name]-[hash]',
        plugins: [liveViewFile],
      })
    : null,
]);

/** @type {import('esbuild').BuildResult<{ write: false, metafile: true }> | null} */
let nativeRtcBundled = null;
if (nativeRtc) {
  const normalizeNodeBuiltins = {
    name: 'normalize-node-builtins',
    setup(b) {
      b.onResolve({ filter: /^\.\/webrtc\.js$/ }, args => {
        if (args.importer.endsWith('webrtc-native.ts')) return { path: './webrtc.mjs', external: true };
        return undefined;
      });
      b.onResolve({ filter: /^[^./][^:]*$/ }, args => {
        if (nodeBuiltinSet.has(args.path)) {
          return { path: args.path === 'module' ? 'module' : `node:${args.path}`, external: true };
        }
        return undefined;
      });
    },
  };
  nativeRtcBundled = await build({
    entryPoints: { 'webrtc-native': /** @type {string} */ (entries['webrtc-native']) },
    outdir: packageRoot,
    write: false,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    metafile: true,
    absWorkingDir: root,
    external: [...pureExternals, './webrtc.mjs'],
    plugins: [normalizeNodeBuiltins],
    banner: { js: "import { createRequire as __chronologCreateRequire } from 'node:module'; const require = __chronologCreateRequire(import.meta.url);" },
    outExtension: { '.js': '.mjs' },
  });
}

const allOutputs = {
  ...bundled.metafile.outputs,
  ...(browserBundled ? browserBundled.metafile.outputs : {}),
  ...(nativeRtcBundled ? nativeRtcBundled.metafile.outputs : {}),
};
const allOutputFiles = [
  ...bundled.outputFiles,
  ...(browserBundled ? browserBundled.outputFiles : []),
  ...(nativeRtcBundled ? nativeRtcBundled.outputFiles : []),
];
const runtimeInputs = [...new Set([
  ...Object.keys(bundled.metafile.inputs),
  ...(browserBundled ? Object.keys(browserBundled.metafile.inputs) : []),
  ...(nativeRtcBundled ? Object.keys(nativeRtcBundled.metafile.inputs) : []),
])].sort();
assert(
  Object.values(allOutputs).flatMap(value => value.imports).every(value =>
    !value.external ||
    value.path.startsWith('node:') ||
    value.path === 'module' ||
    value.path === './webrtc.mjs' ||
    value.path === LIVE_VIEW ||
    value.path === 'quickjs-emscripten-core' ||
    value.path === '@jitl/quickjs-ng-wasmfile-release-sync' ||
    (value.path === 'binaryen' && value.kind === 'dynamic-import')),
  'The session artifact may import only declared zero-node-gyp runtime dependencies',
);

// Verify browser/worker entrypoints never statically pull Node APIs or werift.
for (const entry of Object.keys(portableEntries)) {
  if (entry === 'native' || entry === 'workerd-plugin') continue;
  const entryOut = Object.entries(allOutputs).find(([, value]) =>
    value.entryPoint === relative(root, entries[entry]).replaceAll('\\', '/'));
  assert(entryOut, `Missing bundled entry: ${entry}`);
  const visited = new Set();
  const inspect = (path) => {
    if (visited.has(path)) return;
    visited.add(path);
    const metadata = allOutputs[path];
    assert(metadata, `Missing bundled dependency: ${path}`);
    for (const [source, input] of Object.entries(metadata.inputs)) {
      if (input.bytesInOutput > 0) assert(!/(?:^|\/)werift(?:\/|$)|transport-webrtc\/src\/native\.ts$|\.node$/u.test(source),
        `Worker-compatible entry ${entry} bundles native runtime: ${source}`);
    }
    for (const dependency of metadata.imports) {
      if (dependency.kind === 'dynamic-import') continue;
      assert(!dependency.external || (!dependency.path.startsWith('node:') && dependency.path !== 'werift'),
        `Worker-compatible entry ${entry} statically imports Node/native runtime: ${dependency.path}`);
      if (!dependency.external) inspect(dependency.path);
    }
  };
  inspect(entryOut[0]);
}

// Verify passive browser/worker/index entrypoints do not eagerly load durable storage, QuickJS,
// SQLite-CAS or the machine bridge, and that no entry loads SQLite-CAS eagerly: heavy builtins
// come from a provider (`builtin-providers.ts`) when a program first needs them.
const outputName = path => relative(packageRoot, resolve(root, path)).replaceAll('\\', '/');
const runtimeModules = Object.fromEntries(Object.entries(allOutputs).map(([path, value]) => [outputName(path), {
  inputs: Object.entries(value.inputs).filter(([, input]) => input.bytesInOutput > 0).map(([src]) => src).sort(),
  imports: value.imports.map(input => ({ path: input.external ? input.path : outputName(input.path), kind: input.kind, external: input.external === true })),
}]));

const eagerHeavyImpl = path =>
  /^(?:packages\/peer-session\/src\/(?:browser-capabilities|content)\.ts|packages\/materializer\/src\/(?:quickjs-sandbox|machine-bridge|machine-derivation|derivation-table)\.ts|packages\/sqlite-cas\/|packages\/records\/src\/(?:browser|native|record-envelope|indexeddb-bytes-store)\.ts)/u.test(path);

for (const entry of ['index', 'browser', 'worker']) {
  const entryOut = Object.entries(allOutputs).find(([, value]) =>
    value.entryPoint === relative(root, entries[entry]).replaceAll('\\', '/'));
  assert(entryOut, `Missing protocol entry: ${entry}`);
  const visited = new Set();
  const inspect = path => {
    if (visited.has(path)) return;
    visited.add(path);
    const mod = runtimeModules[path];
    assert(mod, `Missing emitted module: ${path}`);
    for (const input of mod.inputs) {
      assert(!eagerHeavyImpl(input), `Passive ${entry} entry eagerly loads heavy implementation: ${input}`);
      if (entry === 'browser') {
        assert(!/^packages\/peer-session\/src\/(?:browser-device|log-service-runtime|log-application)\.ts$/u.test(input),
          `Page ${entry} entry loads participant ownership: ${input}`);
      }
    }
    for (const dependency of mod.imports) {
      if (!dependency.external && dependency.kind !== 'dynamic-import') inspect(dependency.path);
    }
  };
  inspect(outputName(entryOut[0]));
}

// The entries a page and its worker load (`log-service` opens the page's session) reach SQLite-CAS
// only through a dynamic import: the `chronolog:sqlite` provider's load.
for (const entry of ['index', 'browser', 'worker', 'log-service', 'webrtc']) {
  const entryOut = Object.entries(bundled.metafile.outputs).find(([, value]) =>
    value.entryPoint === relative(root, entries[entry]).replaceAll('\\', '/'));
  if (!entryOut) continue;
  const visited = new Set();
  const inspect = path => {
    if (visited.has(path)) return;
    visited.add(path);
    const mod = runtimeModules[path];
    assert(mod, `Missing emitted module: ${path}`);
    for (const input of mod.inputs) assert(!input.startsWith('packages/sqlite-cas/'), `Entry ${entry} eagerly loads SQLite-CAS: ${input}`);
    for (const dependency of mod.imports) {
      if (!dependency.external && dependency.kind !== 'dynamic-import') inspect(dependency.path);
    }
  };
  inspect(outputName(entryOut[0]));
}

// The tab's entry is one file, so a page's bundler drops only single statements from it. What is left when
// a page uses nothing of it is what runs by itself, and every tab pays for that.
if (browserBundled !== null) {
  const whole = browserBundled.outputFiles.find(file => file.path.endsWith('browser.mjs'))?.text;
  assert(whole, 'The browser entry was not bundled');
  const left = await build({
    stdin: { contents: whole.replace(/^export \{[^}]*\};?$/mu, ''), resolveDir: root }, bundle: true, minify: true, format: 'esm', write: false, external: [...pureExternals, LIVE_VIEW],
  });
  const bytes = left.outputFiles[0].contents.length;
  assert(bytes <= 40 * 1024, `The browser entry keeps ${Math.round(bytes / 1024)} KB in every page (at most 40): something runs at the top of a module`);
}

// What runs processes and the standard programs' texts load with their first use, and who only reads a
// log's rules gets no session (docs/PERFORMANCE.md, "What a page loads").
const processes = /^packages\/materializer\/src\/(?:wasi-proc|derivation-(?:table|job)\.ts|wasm-continuation|std\/text\/)/u;
for (const [entry, later] of Object.entries({
  index: processes, worker: processes, 'log-service': processes, effects: processes,
  rules: /^packages\/(?:peer-session\/src\/log-(?:session|application|service-runtime)\.ts|materializer\/src\/(?:quickjs|wasi))/u,
})) {
  const visited = new Set();
  const inspect = path => {
    if (visited.has(path)) return;
    visited.add(path);
    const mod = runtimeModules[path];
    assert(mod, `Missing emitted module: ${path}`);
    for (const input of mod.inputs) assert(!later.test(input), `Entry ${entry} loads at once what it needs later: ${input}`);
    for (const dependency of mod.imports) if (!dependency.external && dependency.kind !== 'dynamic-import') inspect(dependency.path);
  };
  const output = Object.entries(allOutputs).find(([, value]) => value.entryPoint === relative(root, entries[entry]).replaceAll('\\', '/'));
  assert(output, `No output for entry ${entry}`);
  inspect(outputName(output[0]));
}

// One ML-DSA-65 module for every entry (shared chunks): a copy per entry would mean a page and its
// Worker hold several wasm instances and verification memos, and a workerd host installs only one
const mldsaCopies = Object.entries(runtimeModules)
  .filter(([, mod]) => mod.inputs.includes('packages/protocol/src/mldsa65-wasm.ts')).map(([path]) => path);
assert(mldsaCopies.length === 1, `The session artifact must embed ML-DSA-65 once, found ${mldsaCopies.length}: ${mldsaCopies.join(', ')}`);

// Include compiled sqlite-cas.wasm + manifest for zero-node-gyp deterministic SQLite-CAS in Node, Browser & Cloudflare Workers!
const sqliteWasmPath = join(root, 'packages/sqlite-cas/wasm/sqlite-cas.wasm');
const sqliteManifestPath = join(root, 'packages/sqlite-cas/wasm/manifest.json');
const sqliteWasmBytes = await readFile(sqliteWasmPath);
const sqliteManifestBytes = await readFile(sqliteManifestPath);
const sqliteManifest = JSON.parse(sqliteManifestBytes.toString('utf8'));
assert.equal(hash(sqliteWasmBytes), sqliteManifest.wasmSha256, 'sqlite-cas.wasm digest mismatch against manifest.json');

const exampleFiles = ['local-log', 'seat-log', 'reducer', 'admission-trace', 'interpretation'].map(name => `examples/${name}.mjs`);
const declaration = declarations(Object.values(entries));
const inputs = [...new Set([
  ...runtimeInputs, ...declaration.inputs, ...exampleFiles,
  'LICENSE', 'package.json', 'pnpm-lock.yaml', 'tsconfig.base.json',
  'packages/peer-session/package.json', 'packages/peer-session/README.md',
  'packages/sqlite-cas/wasm/sqlite-cas.wasm', 'packages/sqlite-cas/wasm/manifest.json',
  'packages/protocol/wasm/mldsa65.wasm', 'packages/state-tree/wasm/tree.wasm', 'packages/materializer/wasm/engine.wasm', 'protocols/Cargo.toml', 'protocols/Cargo.lock', 'protocols/abi/Cargo.toml',
  'packages/materializer/reducer-env.d.ts', 'packages/materializer/assets/receipt-verifier.wasm', 'packages/materializer/assets/receipt-verifier-metered.wasm',
  'tools/package-peer-session.mjs', 'tools/lib/npm-cli.mjs', 'tools/lib/bundled-notices.mjs', 'tools/lib/cargo-notices.mjs',
  'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT', 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE',
])].sort();

const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim();
if (changed && !values['allow-dirty']) throw new Error('PEER_SESSION_PACKAGE_REQUIRES_CLEAN_INPUTS');
const dirty = Boolean(changed);
const baseVersion = manifest.version;
const suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}${nativeRtc ? '' : '-relay'}`;
const version = values.release ? baseVersion : `${baseVersion}${baseVersion.includes('-') ? '.' : '-'}g${suffix}`;

await rm(packageRoot, { force: true, recursive: true });
await mkdir(packageRoot, { recursive: true });
const files = new Map();
for (const path of exampleFiles) files.set(path, await readFile(join(root, path)));
for (const file of allOutputFiles) files.set(relative(packageRoot, file.path).replaceAll('\\', '/'), file.contents);
for (const [path, content] of declaration.files) files.set(path, content);
for (const [name, sourceFile] of Object.entries(entries)) {
  const declarationPath = relative(root, sourceFile).replaceAll('\\', '/').replace(/\.ts$/u, '.js');
  files.set(`${name}.d.ts`, `export * from './types/${declarationPath}';\n`);
}
files.set('reducer-env.d.ts', await readFile(join(root, 'packages/materializer/reducer-env.d.ts')));
files.set('wasm/sqlite-cas.wasm', sqliteWasmBytes);
for (const name of ['receipt-verifier.wasm', 'receipt-verifier-metered.wasm']) {
  files.set(`wasm/${name}`, await readFile(join(root, 'packages/materializer/assets', name)));
}
// ML-DSA-65 as a module for runtimes that refuse to compile wasm at run time (workerd):
// import it statically and pass it to `installMLDSA65Module` before the first signature.
files.set('wasm/mldsa65.wasm', await readFile(join(root, 'packages/protocol/wasm/mldsa65.wasm')));
// The state tree likewise (`installStateTree`)
files.set('wasm/state-tree.wasm', await readFile(join(root, 'packages/state-tree/wasm/tree.wasm')));
files.set('wasm/manifest.json', sqliteManifestBytes);
// The Raft/Malachite reactor: read only for a device that takes a committee seat (`loadCommitteeEngine`)
files.set('wasm/engine.wasm', await readFile(join(root, 'packages/materializer/wasm/engine.wasm')));
files.set('LICENSE', await readFile(join(root, 'LICENSE')));
const readme = await readFile(join(root, 'packages/peer-session/README.md'), 'utf8');
const readmeBase = `https://github.com/werg/chronolog/blob/${source}/packages/peer-session/`;
files.set('README.md', readme.replace(/\]\(((?:\.\.\/|src\/)[^)]*)\)/gu,
  (_link, path) => `](${new URL(path, readmeBase).href})`));

const exportsMap = {
  ...Object.fromEntries(Object.keys(entries).map(name => [
    name === 'index' ? '.' : `./${name}`,
    { types: `./${name}.d.ts`, import: `./${name}.mjs` },
  ])),
  './sqlite-cas.wasm': './wasm/sqlite-cas.wasm',
  './receipt-verifier.wasm': './wasm/receipt-verifier.wasm',
  './receipt-verifier-metered.wasm': './wasm/receipt-verifier-metered.wasm',
  './mldsa65.wasm': './wasm/mldsa65.wasm',
  './state-tree.wasm': './wasm/state-tree.wasm',
  './engine.wasm': './wasm/engine.wasm',
  './sqlite-cas-manifest.json': './wasm/manifest.json',
  './reducer-env': { types: './reducer-env.d.ts' },
};

const weriftDir = nativeRtc ? join(root, 'packages/transport-webrtc/node_modules/werift') : null;
const weriftVersion = nativeRtc ? JSON.parse(await readFile(join(/** @type {string} */ (weriftDir), 'package.json'), 'utf8')).version : null;
const bundledNativeRtc = nativeRtc ? `werift@${weriftVersion}` : null;
files.set('THIRD_PARTY_NOTICES.txt', await bundledNpmNotices(root, runtimeInputs)
  + '\nsqlite-vec v0.1.9 (MIT OR Apache-2.0)\n'
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT'), 'utf8')
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE'), 'utf8')
  + '\n' + await cargoNotices(root, 'protocols/Cargo.toml', 'wasm32-wasip1'));

files.set('package.json', JSON.stringify({
  name: '@chronolog/peer-session',
  version,
  license: 'MIT',
  repository: { type: 'git', url: 'git+https://github.com/werg/chronolog.git', directory: 'packages/peer-session' },
  keywords: ['crdt', 'local-first', 'sqlite', 'replication'],
  publishConfig: { access: 'public' },
  type: 'module',
  sideEffects: false,
  description: 'Chronolog Merkle-DAG CRDT peer sessions with hash-pinned QuickJS-NG reducers, deterministic SQLite-CAS WASM, bundled pure-JS WebRTC, and zero native builds',
  exports: exportsMap,
  files: ['examples', 'LICENSE', '*.mjs', '*.d.ts', 'chunks', 'types', 'wasm', 'README.md', 'THIRD_PARTY_NOTICES.txt', 'provenance.json'],
  dependencies: {
    'quickjs-emscripten-core': '0.32.0',
    '@jitl/quickjs-ng-wasmfile-release-sync': '0.32.0',
    binaryen: '123.0.0',
  },
  engines: { node: '>=22.15' },
}, null, 2) + '\n');

for (const [path, content] of files) {
  await mkdir(dirname(join(packageRoot, path)), { recursive: true });
  await writeFile(join(packageRoot, path), content);
}
assert.equal(git(['rev-parse', 'HEAD']).trim(), source, 'Source commit changed during packaging');
assert.equal(git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim(), changed, 'Package inputs changed during packaging');
const sha256 = Object.fromEntries([...files].map(([path, content]) => [path, hash(content)]));
await writeFile(join(packageRoot, 'provenance.json'), JSON.stringify({
  format: 'chronolog-peer-session-package/v3',
  repository: 'werg/chronolog',
  source,
  sourceTree,
  dirty,
  profile: 'chronolog-interpretation-v1',
  zeroNativeBuild: true,
  inputs,
  runtimeInputs,
  runtimeModules,
  nativeRtc,
  bundledNativeRtc,
  sqliteCas: sqliteManifest,
  sha256,
}, null, 2) + '\n');

const packed = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output], {
  cwd: packageRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
}))[0];
const artifact = join(output, `chronolog-peer-session-${suffix}.tgz`);
await rename(join(output, packed.filename), artifact);
process.stdout.write(JSON.stringify({ artifact, version, source, sourceTree, dirty, sha256: hash(await readFile(artifact)) }) + '\n');

function declarations(entryPoints) {
  const configuration = ts.readConfigFile(join(root, 'tsconfig.base.json'), ts.sys.readFile);
  if (configuration.error) throw new Error(ts.flattenDiagnosticMessageText(configuration.error.messageText, '\n'));
  const parsed = ts.parseJsonConfigFileContent(configuration.config, ts.sys, root);
  const out = join(packageRoot, 'types');
  const options = {
    ...parsed.options, rootDir: root, outDir: out, types: ['node'], noEmit: false,
    declaration: true, declarationMap: false, sourceMap: false, emitDeclarationOnly: true, noEmitOnError: true,
  };
  const compiler = ts.createProgram([...entryPoints], options);
  const diagnostics = [...parsed.errors, ...ts.getPreEmitDiagnostics(compiler)];
  if (diagnostics.length) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(diagnostics, {
      getCurrentDirectory: () => root, getCanonicalFileName: name => name, getNewLine: () => '\n',
    }));
  }
  const files = new Map(), inputs = new Set();
  const result = compiler.emit(undefined, (path, content, _bom, _error, sourceFiles) => {
    if (!path.endsWith('.d.ts')) return;
    for (const file of sourceFiles ?? []) inputs.add(relative(root, file.fileName).replaceAll('\\', '/'));
    const rewritten = content.replace(/(['"])(@chronolog\/[^'"]+|chronolog-db)\1/gu, (_match, quote, name) => {
      const sourcePath = parsed.options.paths?.[name]?.[0];
      assert(sourcePath, `Missing declaration alias: ${name}`);
      const destination = join(out, sourcePath.replace(/\.ts$/u, '.js'));
      let local = relative(dirname(path), destination).replaceAll('\\', '/');
      if (!local.startsWith('.')) local = `./${local}`;
      return `${quote}${local}${quote}`;
    });
    const imports = ts.preProcessFile(rewritten, true).importedFiles.map(value => value.fileName);
    assert(imports.every(name => name.startsWith('.') || name === 'quickjs-emscripten-core'),
      `Declarations must be self-contained: ${relative(root, path)} -> ${imports}`);
    files.set(relative(packageRoot, path).replaceAll('\\', '/'), rewritten);
  });
  if (result.emitSkipped || result.diagnostics.length) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(result.diagnostics, {
      getCurrentDirectory: () => root, getCanonicalFileName: name => name, getNewLine: () => '\n',
    }) || 'Peer session declaration emit failed');
  }
  return { files, inputs: [...inputs] };
}
function git(args) { return execFileSync('git', args, { cwd: root, encoding: 'utf8' }); }
function hash(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
