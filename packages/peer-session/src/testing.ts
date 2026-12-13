/**
 * `@chronolog/peer-session/testing`:
 * - Consumer test harnesses for reducers, SQL topics, offline authoring, and multi-peer convergence:
 *   `createTestLog`, `createReducerTest`, and `testReplayDeterminism`.
 * - Low-level snapshot bundle codecs (`encodeSnapshotBundle`, `openSnapshotBundle`, `snapshotCoverage`)
 *   for chaos/conformance tests.
 */
export {
  createTestLog,
  createReducerTest,
  testReplayDeterminism,
  createLogSessionTest,
  type CreateTestLogOptions,
  type CreateReducerTestOptions,
  type TestPeerSpec,
  type TestPeerHandle,
  type TestSubmitOptions,
  type TestApplyResult,
  type TestLogHandle,
  type ReducerTestHandle,
  type ReplayDeterminismStep,
  type LogSessionTestBinding,
  type CreateLogSessionTestOptions,
  type LogSessionTestPeer,
  type LogSessionTestHandle,
} from './test-harness.js'
export { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from './snapshot-codec.js'
export type { OpenedSnapshotBundle, SnapshotBundleHeader, SnapshotCasNode, SnapshotCoverage } from './snapshot-codec.js'
export { createMemoryRtcNetwork, type MemoryRtcNetwork } from './memory-rtc.js'
export { memoryFrameLanePair } from './log-peer-facts.js'
