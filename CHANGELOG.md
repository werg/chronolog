# Changelog

Chronolog separates changes into two categories so applications and coding agents can tell at a
glance whether an upgrade only requires updating the **Outer Shell** packages (SemVer) or also
upgrading **On-Log** pinned standard modules / deterministic-core versions.

## [0.1.0] - 2026-12-01

### Outer Shell (SemVer: `0.1.0`)
- Exported `CHRONOLOG_VERSION`, `CHRONOLOG_PROTOCOL_VERSIONS`, `CHRONOLOG_RUNTIME_INFO`,
  `isValidSemver`, `parseSemver`, `compareSemver`, and `checkRuntimeManifestCompatibility` from
  `@chronolog/protocol`, `@chronolog/peer-session`, and `@chronolog/peer-session/kernel`.
- Enforced strict `$reducers.runtime` compatibility in `TopicKernel` (`UnsupportedReducerRuntimeError`
  on open, `$reducers` transitions, and cache/checkpoint restore) so older clients never silently
  diverge when opening logs created for a newer deterministic runtime.
- Added `session.minClientVersion()`, `session.setMinClientVersion()`, and advisory
  `session.status.minClientVersion` / `session.status.clientUpgradeRecommended`.
- Enhanced `planReducerSync` with `includeStandardModules` and `seals` (`blockedBySeals`).

### On-Log (Standard Modules & Deterministic Core)
- **Deterministic core (`DEFAULT_RUNTIME_MANIFEST`):** unchanged (`quickjs-ng@0.32.0`, `crypto@2`,
  `cas@1`, `sqlite-cas@1#sha256-a01d7069...`, `wasm@1`).
- **`chronolog/builders` (`attestedBuilders`, `attestedReducers`):** added per-topic (and `'*'`)
  `topicPolicies` with `allowAdminBypass: false` (trusted-authority-only upgrades enforced even
  against log administrators, including alias swaps and deletions), `setTopicPolicy`,
  `removeTopicPolicy`, and `topicPolicies` / `topicPolicy` queries.
- **`chronolog/admission`:** added advisory `minClientVersion` register (`setMinClientVersion`,
  `{ kind: 'minClientVersion' }`) across all admission presets.
- Existing logs that want these new control-topic actions can upgrade their pinned
  `chronolog/admission` and `chronolog/builders` modules using
  `planReducerSync({ current, seals, includeStandardModules: true })`.
