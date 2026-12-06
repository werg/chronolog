import { readFile, realpath, stat } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import { arch, platform } from 'node:process'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { immutableProtocolEngineManifest, protocolEngineId, qualifyProtocolEngineArtifact, singleProtocolEngineManifest,
  type ProtocolEngineFactory, type ProtocolEngineManifest, type ProtocolEngineProfile } from './protocol-engine.js'
import { NativeProtocolProcess } from './native-protocol-process.js'

/** Explicit native capability. Passive browser/session imports never load this module. */
export async function createNativeProtocolEngine(options: {
  readonly path: string
  readonly profile: ProtocolEngineProfile
  readonly manifest?: ProtocolEngineManifest
  readonly timeoutMs?: number
}): Promise<ProtocolEngineFactory> {
  if (!isAbsolute(options.path)) throw new Error('PROTOCOL_ENGINE_ABSOLUTE_BINARY_REQUIRED')
  const path = await realpath(options.path), metadata = await stat(path), target = 'native-' + platform + '-' + arch
  if (!metadata.isFile() || metadata.size < 1 || metadata.size > 128 * 1024 * 1024) throw new Error('PROTOCOL_ENGINE_BINARY_INVALID')
  const bytes = await readFile(path)
  const manifest = immutableProtocolEngineManifest(options.manifest ?? singleProtocolEngineManifest(options.profile, target, bytesToHex(sha256Sync(bytes))))
  if (manifest.profile !== options.profile) throw new Error('PROTOCOL_ENGINE_PROFILE')
  const artifact = qualifyProtocolEngineArtifact(manifest, target, bytes), id = protocolEngineId(manifest)
  return Object.freeze({ manifest, artifact, id, async open() {
    qualifyProtocolEngineArtifact(manifest, target, await readFile(path))
    return new NativeProtocolProcess(path, manifest.profile, options.timeoutMs)
  } } satisfies ProtocolEngineFactory)
}
