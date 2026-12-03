/** Actual resolved Vitest configuration is authoritative; environment flags cannot opt out of timing. */
export function resolvedTestProfile(config) {
  if (!config.coverage?.enabled) return 'uninstrumented';
  if (config.coverage.provider !== 'v8') throw new Error('COVERAGE_PROFILE_UNSUPPORTED_PROVIDER');
  return 'v8-precise';
}

export default function setup(project) {
  project.provide('chronologTestProfile', resolvedTestProfile(project.vitest.config));
}
