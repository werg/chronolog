/** Actual resolved Vitest configuration is authoritative; environment flags cannot opt out of timing. */
export function resolvedTestProfile(config) {
  if (!config.coverage?.enabled) return 'uninstrumented';
  if (config.coverage.provider !== 'v8') throw new Error('COVERAGE_PROFILE_UNSUPPORTED_PROVIDER');
  return 'v8-precise';
}

export default function setup(project) {
  validateCoverageProfile(JSON.parse(readFileSync(new URL('./coverage-profile.json', import.meta.url), 'utf8')));
  project.provide('chronologTestProfile', resolvedTestProfile(project.vitest.config));
}
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';

export function validateCoverageProfile(profile) {
  if (profile?.format !== 'chronolog-coverage-profile/v1' || profile.provider !== 'v8' ||
    !profile.allowances || Array.isArray(profile.allowances) || typeof profile.allowances !== 'object' ||
    Object.keys(profile.allowances).length === 0) throw new Error('COVERAGE_PROFILE_INVALID');
  for (const allowance of Object.values(profile.allowances)) {
    if (!Number.isSafeInteger(allowance?.ordinaryMs) || allowance.ordinaryMs <= 0 ||
      !Number.isSafeInteger(allowance.instrumentedMs) || allowance.instrumentedMs < allowance.ordinaryMs) throw new Error('COVERAGE_PROFILE_DEADLINE_INVALID');
  }
}
