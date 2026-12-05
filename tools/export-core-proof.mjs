#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import console from 'node:console';
import process from 'node:process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = join(root, 'specs/lean/ChronologCore.lean');
const target = join(root, 'specs/lean/chronolog-core.export');
const checking = process.argv.includes('--check');
if (process.argv.slice(2).some(argument => argument !== '--check')) throw new Error('Usage: node tools/export-core-proof.mjs [--check]');
const names = [...(await readFile(source, 'utf8')).matchAll(/^theorem (\w+)/gm)].map(match => `Chronolog.Core.${match[1]}`);
if (names.length === 0) throw new Error('No core theorems found');
const prefix = execFileSync('lean', ['--print-prefix'], { encoding: 'utf8' }).trim();
const work = await mkdtemp(join(tmpdir(), 'chronolog-lean-export-'));
try {
  execFileSync('lean', ['-o', join(work, 'ChronologCore.olean'), source], { cwd: root, stdio: 'pipe' });
  const bytes = execFileSync(join(prefix, 'bin/leanexport'), ['ChronologCore', '--', ...names], {
    cwd: root, env: { ...process.env, LEAN_PATH: work }, maxBuffer: 32 * 1024 * 1024,
  });
  const firstLine = bytes.subarray(0, bytes.indexOf(10)).toString('utf8');
  const metadata = JSON.parse(firstLine).meta;
  if (metadata?.lean?.version !== '4.36.0' || metadata?.format?.version !== '3.1.0') throw new Error('Pinned Lean 4.36.0 / export 3.1.0 required');
  if (checking) {
    if (!bytes.equals(await readFile(target))) throw new Error('Core proof export is stale; run pnpm export:lean');
  } else await writeFile(target, bytes);
  console.log(`${checking ? 'Verified' : 'Exported'} ${names.length} core theorems (${bytes.length} bytes)`);
} finally { await rm(work, { recursive: true, force: true }); }
