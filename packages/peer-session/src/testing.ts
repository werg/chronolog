/**
 * `@chronolog/peer-session/testing`: helpers for chaos and conformance tests that need real wire
 * artifacts, such as a snapshot bundle sealed over arbitrary (forged) state. Not for applications:
 * a bundle built here is only as honest as its inputs.
 */
export { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from './snapshot-codec.js'
export type { OpenedSnapshotBundle, SnapshotBundleHeader, SnapshotCasNode, SnapshotCoverage } from './snapshot-codec.js'
