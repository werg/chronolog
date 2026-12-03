import { execNpmSync } from './lib/npm-cli.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { builtinModules } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { parseArgs } from 'node:util';

import { build } from 'esbuild';
import ts from 'typescript';

const root = resolve(import.meta.dirname, '..');
const nodeBuiltinSet = new Set(builtinModules.flatMap(name => name.startsWith('node:') ? [name, name.slice(5)] : [name, `node:${name}`]));
const { values } = parseArgs({
  options: {
    output: { type: 'string', default: 'artifacts/peer-session' },
    'allow-dirty': { type: 'boolean', default: false },
    'no-native-rtc': { type: 'boolean', default: false },
  },
});
const output = resolve(values.output), packageRoot = join(output, 'package');
const nativeRtc = !values['no-native-rtc'];
const source = git(['rev-parse', 'HEAD']).trim(), sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim();

const portableEntries = Object.fromEntries([
  'index', 'native', 'browser', 'worker', 'webrtc', 'websocket', 'kernel', 'mirror', 'workerd-plugin', 'testing', 'reducer-worker',
].map(name => [name, join(root, 'packages/peer-session/src', `${name}.ts`)]));

const entries = {
  ...portableEntries,
  ...(nativeRtc ? { 'webrtc-native': join(root, 'packages/peer-session/src/webrtc-native.ts') } : {}),
};

const pureExternals = [
  'node:*',
  'module',
  'quickjs-emscripten-core',
  '@jitl/quickjs-ng-wasmfile-release-sync',
];

const bundled = await build({
  entryPoints: portableEntries,
  outdir: packageRoot,
  write: false,
  bundle: true,
  splitting: true,
  platform: 'neutral',
  conditions: ['import', 'default'],
  mainFields: ['module', 'main'],
  format: 'esm',
  target: 'es2022',
  metafile: true,
  absWorkingDir: root,
  external: pureExternals,
  outExtension: { '.js': '.mjs' },
  chunkNames: 'chunks/[name]-[hash]',
});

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
    entryPoints: { 'webrtc-native': entries['webrtc-native'] },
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
  ...(nativeRtcBundled ? nativeRtcBundled.metafile.outputs : {}),
};
const allOutputFiles = [
  ...bundled.outputFiles,
  ...(nativeRtcBundled ? nativeRtcBundled.outputFiles : []),
];
const runtimeInputs = [...new Set([
  ...Object.keys(bundled.metafile.inputs),
  ...(nativeRtcBundled ? Object.keys(nativeRtcBundled.metafile.inputs) : []),
])].sort();
assert(
  Object.values(allOutputs).flatMap(value => value.imports).every(value =>
    !value.external ||
    value.path.startsWith('node:') ||
    value.path === 'module' ||
    value.path === './webrtc.mjs' ||
    value.path === 'quickjs-emscripten-core' ||
    value.path === '@jitl/quickjs-ng-wasmfile-release-sync'),
  'The session artifact may import only declared zero-node-gyp runtime dependencies',
);

// Verify browser/worker entrypoints never statically pull Node APIs or werift.
for (const entry of ['index', 'browser', 'worker', 'webrtc', 'websocket', 'kernel', 'mirror']) {
  const entryOut = Object.entries(bundled.metafile.outputs).find(([, value]) =>
    value.entryPoint === relative(root, entries[entry]).replaceAll('\\', '/'));
  assert(entryOut, `Missing bundled entry: ${entry}`);
  const visited = new Set();
  const inspect = (path) => {
    if (visited.has(path)) return;
    visited.add(path);
    const metadata = bundled.metafile.outputs[path];
    assert(metadata, `Missing bundled dependency: ${path}`);
    for (const dependency of metadata.imports) {
      if (dependency.kind === 'dynamic-import') continue;
      assert(!dependency.external || (!dependency.path.startsWith('node:') && dependency.path !== 'werift'),
        `Worker-compatible entry ${entry} statically imports Node/native runtime: ${dependency.path}`);
      if (!dependency.external) inspect(dependency.path);
    }
  };
  inspect(entryOut[0]);
}

// Verify passive browser/worker/index entrypoints do not eagerly load durable storage, QuickJS, or SQLite-CAS.
const outputName = path => relative(packageRoot, resolve(root, path)).replaceAll('\\', '/');
const runtimeModules = Object.fromEntries(Object.entries(allOutputs).map(([path, value]) => [outputName(path), {
  inputs: Object.entries(value.inputs).filter(([, input]) => input.bytesInOutput > 0).map(([src]) => src).sort(),
  imports: value.imports.map(input => ({ path: input.external ? input.path : outputName(input.path), kind: input.kind, external: input.external === true })),
}]));

const eagerHeavyImpl = path =>
  /^(?:packages\/peer-session\/src\/(?:browser-storage-selector|browser-capabilities|session|content|network-content)\.ts|packages\/materializer\/src\/(?:kernel|quickjs-sandbox)\.ts|packages\/sqlite-cas\/|packages\/records\/src\/(?:browser|native|record-envelope|indexeddb-bytes-store)\.ts)/u.test(path);

for (const entry of ['index', 'browser', 'worker']) {
  const entryOut = Object.entries(bundled.metafile.outputs).find(([, value]) =>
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
        assert(!/^packages\/peer-session\/src\/(?:session|runtime|device|browser-device|network)\.ts$/u.test(input),
          `Page ${entry} entry loads participant ownership: ${input}`);
      }
    }
    for (const dependency of mod.imports) {
      if (!dependency.external && dependency.kind !== 'dynamic-import') inspect(dependency.path);
    }
  };
  inspect(outputName(entryOut[0]));
}

// Include compiled sqlite-cas.wasm + manifest for zero-node-gyp deterministic SQLite-CAS in Node, Browser & Cloudflare Workers!
const sqliteWasmPath = join(root, 'packages/sqlite-cas/wasm/sqlite-cas.wasm');
const sqliteManifestPath = join(root, 'packages/sqlite-cas/wasm/manifest.json');
const sqliteWasmBytes = await readFile(sqliteWasmPath);
const sqliteManifestBytes = await readFile(sqliteManifestPath);
const sqliteManifest = JSON.parse(sqliteManifestBytes.toString('utf8'));
assert.equal(hash(sqliteWasmBytes), sqliteManifest.wasmSha256, 'sqlite-cas.wasm digest mismatch against manifest.json');

// Package only the checked-in verifier bytes matching the local runtime pins.
// Rebuilt artifacts must pass qualification before replacing these release inputs.
const proofDescriptorPath = 'packages/materializer/src/device-registry-proof-artifact.ts';
const proofDescriptor = ts.createSourceFile(proofDescriptorPath, await readFile(join(root, proofDescriptorPath), 'utf8'), ts.ScriptTarget.Latest, true);
const proofAssets = new Map();
for (const [name, pin] of [
  ['device-registry-verifier.wasm', 'DEVICE_REGISTRY_VERIFIER_SHA256'],
  ['device-registry-verifier-metered.wasm', 'DEVICE_REGISTRY_METERED_VERIFIER_SHA256'],
]) {
  const bytes = await readFile(join(root, 'packages/materializer/assets', name));
  assert.equal(hash(bytes), proofArtifactPin(proofDescriptor, pin), `${name} digest mismatch against ${proofDescriptorPath}`);
  proofAssets.set(name, bytes);
}

const declaration = declarations(Object.values(entries));
const inputs = [...new Set([
  ...runtimeInputs, ...declaration.inputs,
  'package.json', 'pnpm-lock.yaml', 'tsconfig.base.json',
  'packages/peer-session/package.json', 'packages/peer-session/README.md',
  'packages/sqlite-cas/wasm/sqlite-cas.wasm', 'packages/sqlite-cas/wasm/manifest.json',
  proofDescriptorPath,
  ...[...proofAssets.keys()].map(name => `packages/materializer/assets/${name}`),
  'tools/package-peer-session.mjs', 'tools/lib/npm-cli.mjs',
])].sort();

const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim();
if (changed && !values['allow-dirty']) throw new Error('PEER_SESSION_PACKAGE_REQUIRES_CLEAN_INPUTS');
const dirty = Boolean(changed);
const baseVersion = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')).version;
const suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}${nativeRtc ? '' : '-relay'}`;
const version = `${baseVersion}-g${suffix}`;

await rm(packageRoot, { force: true, recursive: true });
await mkdir(packageRoot, { recursive: true });
const files = new Map();
for (const file of allOutputFiles) files.set(relative(packageRoot, file.path).replaceAll('\\', '/'), file.contents);
for (const [path, content] of declaration.files) files.set(path, content);
for (const name of Object.keys(entries)) files.set(`${name}.d.ts`, `export * from './types/packages/peer-session/src/${name}.js';\n`);
files.set('wasm/sqlite-cas.wasm', sqliteWasmBytes);
files.set('wasm/manifest.json', sqliteManifestBytes);
for (const [name, bytes] of proofAssets) files.set(`wasm/${name}`, bytes);
files.set('README.md', await readFile(join(root, 'packages/peer-session/README.md')));

const exportsMap = {
  ...Object.fromEntries(Object.keys(entries).map(name => [
    name === 'index' ? '.' : `./${name}`,
    { types: `./${name}.d.ts`, import: `./${name}.mjs` },
  ])),
  './sqlite-cas.wasm': './wasm/sqlite-cas.wasm',
  './sqlite-cas-manifest.json': './wasm/manifest.json',
  './device-registry-verifier.wasm': './wasm/device-registry-verifier.wasm',
  './device-registry-verifier-metered.wasm': './wasm/device-registry-verifier-metered.wasm',
};

const weriftDir = nativeRtc ? join(root, 'packages/transport-webrtc/node_modules/werift') : null;
const weriftVersion = nativeRtc ? JSON.parse(await readFile(join(weriftDir, 'package.json'), 'utf8')).version : null;
const bundledNativeRtc = nativeRtc ? `werift@${weriftVersion}` : null;
/**
 * werift's npm package ships no LICENSE file; this is the upstream one
 * (github.com/shinyoshiaki/werift-webrtc, LICENSE), carried with the bundle as MIT requires.
 */
const WERIFT_LICENSE = `MIT License

Copyright (c) 2020 shinyoshiaki

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`;

/**
 * THIRD_PARTY_NOTICES.txt for the native WebRTC bundle: every npm package esbuild inlined into
 * webrtc-native.mjs (from its metafile), each with its version, licence id and full licence text.
 * A bundled package without a licence text fails the build.
 */
async function nativeRtcNotices(metafile) {
  const packages = new Map();
  for (const input of Object.keys(metafile.inputs)) {
    const at = input.lastIndexOf('node_modules/');
    if (at < 0) continue;
    const rest = input.slice(at + 'node_modules/'.length).split('/');
    const name = rest[0].startsWith('@') ? `${rest[0]}/${rest[1]}` : rest[0];
    const dir = join(root, input.slice(0, at + 'node_modules/'.length) + name);
    if (!packages.has(name)) packages.set(name, dir);
  }
  const sections = [];
  for (const name of [...packages.keys()].sort()) {
    const dir = packages.get(name);
    const pkg = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8'));
    let text = null;
    for (const file of ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'LICENCE', 'license', 'license.md', 'LICENSE-MIT']) {
      text = await readFile(join(dir, file), 'utf8').catch(() => null);
      if (text !== null) break;
    }
    if (text === null && name === 'werift') text = WERIFT_LICENSE;
    assert(text !== null, `bundled package ${name}@${pkg.version} has no licence text`);
    let section = `${name}@${pkg.version} (${pkg.license})\n\n${text.trim()}\n`;
    const extra = await readFile(join(dir, 'THIRD_PARTY_LICENSES_LIBWEBRTC.txt'), 'utf8').catch(() => null);
    if (extra !== null) section += `\n${extra.trim()}\n`;
    sections.push(section);
  }
  assert(packages.has('werift'), 'werift is bundled into webrtc-native.mjs');
  return `Third-party software bundled into webrtc-native.mjs\n\n${sections.join('\n' + '-'.repeat(78) + '\n\n')}`;
}

if (nativeRtc) files.set('THIRD_PARTY_NOTICES.txt', await nativeRtcNotices(nativeRtcBundled.metafile));

files.set('package.json', JSON.stringify({
  name: '@chronolog/peer-session',
  version,
  type: 'module',
  description: 'Chronolog Merkle-DAG CRDT peer sessions with hash-pinned QuickJS-NG reducers, deterministic SQLite-CAS WASM, bundled pure-JS WebRTC, and zero native builds',
  exports: exportsMap,
  files: ['*.mjs', '*.d.ts', 'chunks', 'types', 'wasm', 'README.md', ...(nativeRtc ? ['THIRD_PARTY_NOTICES.txt'] : []), 'provenance.json'],
  dependencies: {
    'quickjs-emscripten-core': '0.32.0',
    '@jitl/quickjs-ng-wasmfile-release-sync': '0.32.0',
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
  format: 'chronolog-peer-session-package/v2',
  repository: 'werg/chronolog',
  source,
  sourceTree,
  dirty,
  profile: 'chronolog-crdt-v2',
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

function proofArtifactPin(descriptor, name) {
  const matches = descriptor.statements.flatMap(statement => {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const) ||
        !statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return [];
    return statement.declarationList.declarations.filter(declaration => ts.isIdentifier(declaration.name) && declaration.name.text === name);
  });
  assert.equal(matches.length, 1, `Missing or ambiguous verifier pin: ${name}`);
  const value = matches[0].initializer;
  assert(value && ts.isStringLiteral(value) && /^[0-9a-f]{64}$/.test(value.text), `Invalid verifier pin: ${name}`);
  return value.text;
}
