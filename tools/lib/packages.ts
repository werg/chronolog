// Single source of truth for Chronolog workspace packages across version bumping,
// standalone packaging, npm bootstrapping, downstream syncing, and release recording.

export type PackageKind = 'session' | 'pack' | 'standalone' | 'internal'

export interface WorkspacePackage {
  readonly id: string
  readonly name: string
  readonly dir: string
  readonly manifest: string
  readonly kind: PackageKind
  readonly publishable: boolean
  readonly coordinatedVersion: boolean
  readonly slug?: string
  readonly artifactDir?: string
  readonly evidenceDir?: string
}

export const WORKSPACE_PACKAGES: readonly WorkspacePackage[] = [
  // Primary publishable packages
  {
    id: 'peer-session',
    name: '@chronolog/peer-session',
    dir: 'packages/peer-session',
    manifest: 'packages/peer-session/package.json',
    kind: 'session',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-peer-session',
    artifactDir: 'artifacts/peer-session',
    evidenceDir: 'peer-session',
  },
  {
    id: 'pack',
    name: '@chronolog/pack',
    dir: 'packages/pack',
    manifest: 'packages/pack/package.json',
    kind: 'pack',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-pack',
    artifactDir: 'artifacts/pack',
    evidenceDir: 'pack',
  },

  // Standalone publishable building-block packages
  {
    id: 'protocol',
    name: '@chronolog/protocol',
    dir: 'packages/protocol',
    manifest: 'packages/protocol/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-protocol',
    artifactDir: 'artifacts/standalone/protocol',
    evidenceDir: 'standalone/protocol',
  },
  {
    id: 'crypto',
    name: '@chronolog/crypto',
    dir: 'packages/crypto',
    manifest: 'packages/crypto/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-crypto',
    artifactDir: 'artifacts/standalone/crypto',
    evidenceDir: 'standalone/crypto',
  },
  {
    id: 'records',
    name: '@chronolog/records',
    dir: 'packages/records',
    manifest: 'packages/records/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-records',
    artifactDir: 'artifacts/standalone/records',
    evidenceDir: 'standalone/records',
  },
  {
    id: 'prolly',
    name: '@chronolog/prolly',
    dir: 'packages/prolly',
    manifest: 'packages/prolly/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-prolly',
    artifactDir: 'artifacts/standalone/prolly',
    evidenceDir: 'standalone/prolly',
  },
  {
    id: 'kernel',
    name: '@chronolog/kernel',
    dir: 'packages/kernel',
    manifest: 'packages/kernel/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-kernel',
    artifactDir: 'artifacts/standalone/kernel',
    evidenceDir: 'standalone/kernel',
  },
  {
    id: 'sqlite-cas',
    name: 'chronolog-db',
    dir: 'packages/sqlite-cas',
    manifest: 'packages/sqlite-cas/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-db',
    artifactDir: 'artifacts/standalone/sqlite-cas',
    evidenceDir: 'standalone/sqlite-cas',
  },
  {
    id: 'materializer',
    name: '@chronolog/materializer',
    dir: 'packages/materializer',
    manifest: 'packages/materializer/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-materializer',
    artifactDir: 'artifacts/standalone/materializer',
    evidenceDir: 'standalone/materializer',
  },
  {
    id: 'derivations',
    name: '@chronolog/derivations',
    dir: 'packages/derivations',
    manifest: 'packages/derivations/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-derivations',
    artifactDir: 'artifacts/standalone/derivations',
    evidenceDir: 'standalone/derivations',
  },

  {
    id: 'ui',
    name: '@chronolog/ui',
    dir: 'packages/ui',
    manifest: 'packages/ui/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-ui',
    artifactDir: 'artifacts/standalone/ui',
    evidenceDir: 'standalone/ui',
  },
  {
    id: 'he',
    name: '@chronolog/he',
    dir: 'packages/he',
    manifest: 'packages/he/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-he',
    artifactDir: 'artifacts/standalone/he',
    evidenceDir: 'standalone/he',
  },
  {
    id: 'relay',
    name: '@chronolog/relay',
    dir: 'packages/relay',
    manifest: 'packages/relay/package.json',
    kind: 'standalone',
    publishable: true,
    coordinatedVersion: true,
    slug: 'chronolog-relay',
    artifactDir: 'artifacts/standalone/relay',
    evidenceDir: 'standalone/relay',
  },

  // Internal-only unpublished packages (bundled into peer-session / standalone archives)
  {
    id: 'authority',
    name: '@chronolog/authority',
    dir: 'packages/authority',
    manifest: 'packages/authority/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: true,
  },
  {
    id: 'home-identity',
    name: '@chronolog/home-identity',
    dir: 'packages/home-identity',
    manifest: 'packages/home-identity/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: true,
  },
  {
    id: 'zk-seat',
    name: '@chronolog/zk-seat',
    dir: 'packages/zk-seat',
    manifest: 'packages/zk-seat/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: true,
  },
  {
    id: 'state-tree',
    name: '@chronolog/state-tree',
    dir: 'packages/state-tree',
    manifest: 'packages/state-tree/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: true,
  },
  {
    id: 'canonical',
    name: '@chronolog/canonical',
    dir: 'packages/canonical',
    manifest: 'packages/canonical/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: false,
  },
  {
    id: 'transport-webrtc',
    name: '@chronolog/transport-webrtc',
    dir: 'packages/transport-webrtc',
    manifest: 'packages/transport-webrtc/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: false,
  },
  {
    id: 'verify',
    name: '@chronolog/verify',
    dir: 'packages/verify',
    manifest: 'packages/verify/package.json',
    kind: 'internal',
    publishable: false,
    coordinatedVersion: false,
  },
]

/** All packages published to npm. */
export const PUBLISHABLE_PACKAGES: readonly WorkspacePackage[] = WORKSPACE_PACKAGES.filter(pkg => pkg.publishable)

/** Standalone building-block packages built by `tools/package-standalone.ts`. */
export const STANDALONE_PACKAGES: readonly WorkspacePackage[] = WORKSPACE_PACKAGES.filter(pkg => pkg.kind === 'standalone')

/** Internal-only workspace packages (never published directly to npm). */
export const INTERNAL_PACKAGES: readonly WorkspacePackage[] = WORKSPACE_PACKAGES.filter(pkg => !pkg.publishable)

/** Coordinated version manifests bumped together by `tools/bump-versions.ts`. */
export const ALL_MANIFESTS: Readonly<Record<string, string>> = {
  root: 'package.json',
  ...Object.fromEntries(WORKSPACE_PACKAGES.filter(pkg => pkg.coordinatedVersion).map(pkg => [pkg.id, pkg.manifest])),
}
