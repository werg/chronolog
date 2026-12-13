import { bundledNpmNotices } from './lib/bundled-notices.mjs';
import { execNpmSync } from './lib/npm-cli.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { basename, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { parseArgs } from 'node:util';

import { build } from 'esbuild';
import ts from 'typescript';

const root = resolve(import.meta.dirname, '..');
const declarationNames = ['index', 'payload', 'rules'];
const { values } = parseArgs({ options: { output: { type: 'string', default: 'artifacts/signals' },
  release: { type: 'boolean', default: false },
  'allow-dirty': { type: 'boolean', default: false } } });
if (values.release && values['allow-dirty']) throw new Error('Release archives require a clean tree');
const output = resolve(values.output), entry = join(root, 'packages/signals/src/index.ts');
const source = git(['rev-parse', 'HEAD']).trim();
const bundled = await build({ entryPoints: [entry], outfile: join(output, 'index.mjs'), write: false,
  bundle: true, platform: 'browser', format: 'esm', target: 'es2022', metafile: true, absWorkingDir: root });
const runtimeInputs = Object.keys(bundled.metafile.inputs).sort();
const unexpected = runtimeInputs.filter(path => !(/^packages\/(signals|canonical)\/src\//u.test(path) ||
  /^packages\/protocol\/src\/(?:primitives|bytes|errors|standard-constants|mldsa65|mldsa65-wasm)\.ts$/u.test(path) ||
  /(?:^|\/)node_modules\/@noble\/(?:post-quantum|hashes)\//u.test(path) ||
  /(?:^|\/)node_modules\/@noble\/curves\/(?:abstract\/(?:fft|modular)|utils)\.js$/u.test(path)));
assert.equal(unexpected.length, 0, `Signals artifact must contain only signal, canonical codec and shared signature primitives: ${unexpected.join(', ')}`);
assert(Object.values(bundled.metafile.outputs).every(value => value.imports.length === 0), 'Signals ESM must have no external imports');

const inputs = [...new Set([...runtimeInputs, 'LICENSE', 'packages/signals/package.json', 'packages/signals/README.md',
  'packages/canonical/package.json', 'packages/protocol/package.json', 'package.json', 'pnpm-lock.yaml', 'tsconfig.base.json',
  'tools/package-signals.mjs', 'tools/lib/npm-cli.mjs', 'tools/lib/bundled-notices.mjs', 'tools/test-signals-package.mjs'])].sort();
const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim();
if (changed && !values['allow-dirty']) throw new Error('SIGNALS_PACKAGE_REQUIRES_CLEAN_INPUTS (commit package inputs before building)');
const declarations = emitDeclarations();
const declarationFiles = [...declarations.keys()].sort();
const license = await readFile(join(root, 'LICENSE'));
const readme = await readFile(join(root, 'packages/signals/README.md'));
for (const text of declarations.values()) {
  const imports = ts.preProcessFile(text, true).importedFiles.map(value => value.fileName);
  assert(imports.every(name => name === './payload.js' || name === './rules.js' || name === './signing-key.js') && !/reference\s+(?:types|path)=/u.test(text),
    'Signals declarations must be self-contained and portable');
}
assert.equal(git(['rev-parse', 'HEAD']).trim(), source, 'Signals source commit changed during packaging');
assert.equal(git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim(), changed,
  'Signals package inputs changed during packaging');

const baseVersion = JSON.parse(await readFile(join(root, 'packages/signals/package.json'), 'utf8')).version;
const dirty = Boolean(changed), suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}`, version = values.release ? baseVersion : `${baseVersion}-g${suffix}`;
await mkdir(output, { recursive: true });
await writeFile(join(output, 'index.mjs'), bundled.outputFiles[0].contents);
for (const [name, text] of declarations) await writeFile(join(output, name), text);
await writeFile(join(output, 'THIRD_PARTY_NOTICES.txt'), await bundledNpmNotices(root, runtimeInputs));
await writeFile(join(output, 'LICENSE'), license);
await writeFile(join(output, 'README.md'), readme);
const packageJson = { name: '@chronolog/signals', version, license: 'MIT', type: 'module',
  description: 'Standalone signed, expiring live messages without a database or finality protocol',
  repository: { type: 'git', url: 'git+https://github.com/werg/chronolog.git', directory: 'packages/signals' },
  publishConfig: { access: 'public' },
  exports: { '.': { types: './index.d.ts', import: './index.mjs' } },
  files: ['LICENSE', 'THIRD_PARTY_NOTICES.txt', 'index.mjs', ...declarationFiles, 'provenance.json', 'README.md'], dependencies: {} };
await writeFile(join(output, 'package.json'), JSON.stringify(packageJson, null, 2) + '\n');
const sha256 = Object.fromEntries(await Promise.all(['LICENSE', 'THIRD_PARTY_NOTICES.txt', 'index.mjs', ...declarationFiles, 'README.md', 'package.json']
  .map(async name => [name, hash(await readFile(join(output, name)))])));
await writeFile(join(output, 'provenance.json'), JSON.stringify({ format: 'chronolog-signals-package/v1',
  repository: 'werg/chronolog', source, dirty, inputs, runtimeInputs, sha256 }, null, 2) + '\n');
const packed = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output], {
  cwd: output, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
}))[0];
const artifact = join(output, `chronolog-signals-${suffix}.tgz`);
await rename(join(output, packed.filename), artifact);
process.stdout.write(JSON.stringify({ artifact, version, source, dirty, sha256: hash(await readFile(artifact)) }) + '\n');

function emitDeclarations() {
  const config = ts.readConfigFile(join(root, 'tsconfig.base.json'), ts.sys.readFile);
  if (config.error) throw new Error(ts.flattenDiagnosticMessageText(config.error.messageText, '\n'));
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  const program = ts.createProgram([entry, join(root, 'packages/protocol/src/primitives.ts')], { ...parsed.options, types: [], noEmit: false,
    declaration: true, declarationMap: false, sourceMap: false, emitDeclarationOnly: true, noEmitOnError: true });
  const diagnostics = [...parsed.errors, ...ts.getPreEmitDiagnostics(program)];
  if (diagnostics.length) throw new Error(ts.formatDiagnosticsWithColorAndContext(diagnostics, {
    getCurrentDirectory: () => root, getCanonicalFileName: name => name, getNewLine: () => '\n',
  }));
  const files = new Map();
  for (const name of declarationNames) {
    const file = program.getSourceFile(join(root, 'packages/signals/src', `${name}.ts`));
    assert(file, `Signals declaration source missing: ${name}.ts`);
    const result = program.emit(file, (path, text) => files.set(basename(path), text), undefined, true);
    assert(!result.emitSkipped, `Signals declaration emit failed: ${relative(root, file.fileName)}`);
  }
  assert.deepEqual([...files.keys()].sort(), declarationNames.map(name => `${name}.d.ts`).sort());
  // Inline only the portable signing capability type. Runtime signing stays in the owning
  // package, and consumers never need a workspace-only @chronolog/protocol dependency.
  const primitives = program.getSourceFile(join(root, 'packages/protocol/src/primitives.ts'));
  assert(primitives, 'Signing capability source missing');
  let capability;
  program.emit(primitives, (_path, text) => {
    const parsed = ts.createSourceFile('primitives.d.ts', text, ts.ScriptTarget.Latest, true);
    const declaration = parsed.statements.find(value => ts.isInterfaceDeclaration(value) && value.name.text === 'SigningPrivateKey');
    assert(declaration, 'Signing capability declaration missing');
    capability = declaration.getFullText(parsed).trim() + '\n';
  }, undefined, true);
  assert(capability, 'Signing capability declaration emit failed');
  files.set('signing-key.d.ts', capability);
  files.set('index.d.ts', files.get('index.d.ts').replace(/(['"])@chronolog\/protocol\/primitives\1/gu, "'./signing-key.js'"));
  return files;
}
function git(args) { return execFileSync('git', args, { cwd: root, encoding: 'utf8' }); }
function hash(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
