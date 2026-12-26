// The pinned Emscripten toolchain that builds packages/sqlite-cas/wasm/sqlite-cas.wasm. The
// official emscripten-releases archive is fetched by its build commit and checked against its
// SHA-256 before extraction: no emsdk checkout, no moving `latest`, no local default changes.
// 4.0.16 is the release that built the binary pinned before this pin existed (it reproduces it
// byte for byte), so changing it is a deliberate builtin-id change, never a drive-by upgrade.
import { createHash } from 'node:crypto'
import console from 'node:console'
import { spawnSync, type SpawnSyncOptions, type SpawnSyncReturns } from 'node:child_process'
import { createReadStream, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import process from 'node:process'

export const EMSCRIPTEN_TOOLCHAIN = Object.freeze({
  emscripten: '4.0.16',
  releasesCommit: 'e68ea3dc5ca3eda4e2bba62359b033074e506925',
  host: 'linux-x86_64',
  archive: 'https://storage.googleapis.com/webassembly/emscripten-releases-builds/linux/e68ea3dc5ca3eda4e2bba62359b033074e506925/wasm-binaries.tar.xz',
  archiveSha256: 'c1ad0e9259eec965eb9724bbe5ca3fce45939da58d840f9eda71c52f83447561',
})

export interface InstalledEmscriptenToolchain {
  readonly root: string
  readonly install: string
  readonly emcc: string
  readonly emscriptenRoot: string
  readonly cacheDir: string
}

/** Where the toolchain is cached: `CHRONOLOG_EMSCRIPTEN_CACHE`, else the user cache directory. */
export function defaultEmscriptenCache(): string {
  if (process.env.CHRONOLOG_EMSCRIPTEN_CACHE) return process.env.CHRONOLOG_EMSCRIPTEN_CACHE
  return join(process.env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'chronolog', 'emscripten')
}

async function fileSha256(path: string): Promise<string> {
  const h = createHash('sha256')
  for await (const chunk of createReadStream(path)) h.update(chunk as Uint8Array)
  return h.digest('hex')
}

function run(cmd: string, args: readonly string[], options: SpawnSyncOptions = {}): SpawnSyncReturns<Buffer | string> {
  const res = spawnSync(cmd, args, { stdio: 'inherit', ...options })
  if (res.error) throw res.error
  if (res.status !== 0) throw new Error(`EMSCRIPTEN_INSTALL_FAILED: ${cmd} ${args.join(' ')} exited ${res.status}`)
  return res
}

/**
 * Install the pinned toolchain under `cacheRoot` (idempotent) and return its paths. Linux x86_64
 * only: the archive and its digest are the Linux x86_64 build, and other hosts' compilers are not
 * qualified to produce the pinned bytes.
 */
export async function installEmscripten(cacheRoot = defaultEmscriptenCache()): Promise<InstalledEmscriptenToolchain> {
  if (!cacheRoot.startsWith('/')) throw new Error('EMSCRIPTEN_CACHE_NOT_ABSOLUTE: give an absolute cache directory')
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    throw new Error(`EMSCRIPTEN_HOST_UNSUPPORTED: the pinned Emscripten ${EMSCRIPTEN_TOOLCHAIN.emscripten} toolchain is qualified on Linux x86_64 only (this host is ${process.platform}-${process.arch})`)
  }
  const pin = EMSCRIPTEN_TOOLCHAIN
  const root = join(cacheRoot, `${pin.emscripten}-${pin.archiveSha256.slice(0, 16)}`)
  const stamp = join(root, '.chronolog-sha256')
  if (!(existsSync(stamp) && readFileSync(stamp, 'utf8').trim() === pin.archiveSha256)) {
    const downloads = join(cacheRoot, 'downloads')
    mkdirSync(downloads, { recursive: true })
    const archive = join(downloads, `${pin.archiveSha256}.tar.xz`)
    if (!existsSync(archive) || await fileSha256(archive) !== pin.archiveSha256) {
      console.log(`Fetching Emscripten ${pin.emscripten} (${pin.releasesCommit})...`)
      run('curl', ['--fail', '--no-progress-meter', '--location', '--retry', '3', '--proto', '=https', '--tlsv1.2', pin.archive, '-o', `${archive}.partial`])
      const got = await fileSha256(`${archive}.partial`)
      if (got !== pin.archiveSha256) {
        rmSync(`${archive}.partial`, { force: true })
        throw new Error(`EMSCRIPTEN_ARCHIVE_DIGEST_MISMATCH: expected ${pin.archiveSha256}, got ${got}`)
      }
      renameSync(`${archive}.partial`, archive)
    }
    rmSync(root, { recursive: true, force: true })
    const partial = `${root}.partial`
    rmSync(partial, { recursive: true, force: true })
    mkdirSync(partial, { recursive: true })
    run('tar', ['-xJf', archive, '-C', partial])
    renameSync(partial, root)
    writeFileSync(stamp, `${pin.archiveSha256}\n`)
    // The extracted tree is stamped with the archive digest; the 350 MB archive is not kept
    rmSync(archive, { force: true })
  }
  const install = join(root, 'install')
  const toolchain: InstalledEmscriptenToolchain = {
    root,
    install,
    emcc: join(install, 'emscripten', 'emcc'),
    emscriptenRoot: join(install, 'emscripten'),
    cacheDir: join(install, 'emscripten', 'cache'),
  }
  const version = readFileSync(join(toolchain.emscriptenRoot, 'emscripten-version.txt'), 'utf8').trim().replace(/^"|"$/g, '').replace(/-git$/, '')
  if (version !== pin.emscripten) throw new Error(`EMSCRIPTEN_VERSION_MISMATCH: ${root} holds ${version}, not ${pin.emscripten}`)
  return toolchain
}

/**
 * An emcc config for the installed toolchain that runs its JavaScript passes on this Node. The
 * glue's minified output does not depend on the Node version (Node 22 and the release's bundled
 * Node produce the same bytes); the compiler, binaryen and the prebuilt sysroot come from the pin.
 */
export function writeEmscriptenConfig(toolchain: InstalledEmscriptenToolchain, path: string): string {
  const py = (s: string): string => `'${s.replaceAll('\\', '\\\\').replaceAll("'", "\\'")}'`
  writeFileSync(path, [
    `LLVM_ROOT = ${py(join(toolchain.install, 'bin'))}`,
    `BINARYEN_ROOT = ${py(toolchain.install)}`,
    `NODE_JS = ${py(process.execPath)}`,
    `CACHE = ${py(toolchain.cacheDir)}`,
    // Never build or replace a library: the prebuilt sysroot of the pinned release is the input
    'FROZEN_CACHE = True',
    '',
  ].join('\n'))
  return path
}
