import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { join, resolve } from 'node:path'
import { expect, it } from 'vitest'

// Samples of ProVerif's printed forms, including the variable renames and [] suffixes.
const proofs = {
  'anonymous_envelopes.pv': ['Observational equivalence'],
  'key_exposure.pv': [
    'event(Accepted(log_1,group_1,epoch_1,recipient_2)) ==> event(Issued(log_1,group_1,epoch_1,recipient_2)) || event(Compromised(epoch_1))',
  ],
  'mlkem_secrecy.pv': ['not attacker(epochkey[])'],
  'group_recipient.pv': ['not attacker(newEpoch[])', 'not attacker(message[])'],
  'opaque_partition_settlement.pv': [
    'not attacker(secretPayload[])',
    'event(DigestAccepted(groupId[],ct_2)) ==> event(Settled(groupId[],ct_2))',
    'event(SettledOpened(groupId[],m_1)) ==> event(Authored(groupId[],m_1))',
  ],
  'link_key.pv': [
    'not attacker(linkData[])',
    'event(OffererAccepts(a_1,b_1,t_1,k_1)) ==> event(AnswererAccepts(a_1,b_1,t_1,k_1))',
    'event(AnswererConfirms(a_1,b_1,t_1,k_1)) ==> event(OffererAccepts(a_1,b_1,t_1,k_1))',
  ],
}

function run(mode: string) {
  const dir = ownedTempDir('crypto-runner-')
  try {
    writeFileSync(join(dir, 'package.json'), '{"type":"commonjs"}\n')
    const stub = `#!${process.execPath}
const fs = require('node:fs');
const path = process.argv.at(-1);
const mode = ${JSON.stringify(mode)};
const control = path.includes('crypto-control-') && mode !== 'ignored-control';
if (path.endsWith('.spthy')) {
  const names = [...fs.readFileSync(path, 'utf8').matchAll(/^lemma\\s+(\\w+)\\s*:\\s*(exists-trace)?/gm)];
  for (const [, name, kind] of mode === 'missing-lemma' ? names.slice(1) : names) {
    const failed = mode === 'false' || (control && (name === 'child_grant_never_leaks_parent_content' || name === 'lockbox_sole_post_quantum_suite'));
    console.log(name + ' (' + (mode === 'wrong-kind' ? 'all-traces' : kind || 'all-traces') + '): ' +
      (failed ? 'falsified - found trace' : 'verified') + ' (1 steps)');
  }
  if (mode === 'warning') console.log('WARNING: 1 wellformedness check failed!');
  if (mode === 'stderr-warning') console.error('WARNING: 1 wellformedness check failed!');
} else {
  const queries = ${JSON.stringify(proofs)}[require('node:path').basename(path)];
  if (path.endsWith('group_recipient.pv')) {
    if (mode === 'missing-query') queries.pop();
    if (mode === 'duplicate') queries[1] = queries[0];
    if (mode === 'wrong-query') queries[1] = 'not attacker(unrelated[])';
  }
  if (mode === 'inconsistent' && path.endsWith('opaque_partition_settlement.pv')) {
    queries[1] = queries[1].replace('ct_2', 'ct_3');
  }
  for (const query of queries) {
    const failed = mode === 'false-query' || (control && (query.includes('DigestAccepted') || query.startsWith('event(AnswererConfirms')));
    console.log('RESULT ' + query + ' is ' + (mode === 'unknown' ? 'unknown' : failed ? 'false' : 'true') + '.');
  }
}
if (mode === 'exit-error') process.exit(1);
`
    for (const tool of ['tamarin-prover', 'proverif']) writeFileSync(join(dir, tool), stub, { mode: 0o755 })
    return spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), '--require-tools'], {
      env: { ...process.env, PATH: dir }, encoding: 'utf8',
    })
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

// Stub executables use POSIX shebangs. The native proof workflow runs on Linux.
it.skipIf(process.platform === 'win32')('requires every native verdict and every negative control', () => {
  const success = run('true')
  expect(success.status, success.stdout + success.stderr).toBe(0)
  expect(success.stdout).toContain('COMPLETE: 10 proof files verified; 0 skipped; 0 failed.')
})

it.skipIf(process.platform === 'win32').each(Object.entries({
  'false': 'unexpected verdict',
  'false-query': 'unexpected verdict',
  'warning': 'wellformedness check failed',
  'stderr-warning': 'wellformedness check failed',
  'unknown': 'inconclusive',
  'missing-lemma': 'missing proof results',
  'missing-query': 'missing proof results: notattacker(message)',
  'duplicate': 'duplicate result',
  'wrong-query': 'unexpected or duplicate result',
  'wrong-kind': 'unexpected or duplicate result',
  'ignored-control': 'unexpected verdict',
  'exit-error': 'checker exited 1',
  'inconsistent': 'inconsistent query variable',
}))('rejects %s output from native provers', (mode, reason) => {
  const result = run(mode)
  expect(result.status, mode).toBe(1)
  expect(result.stderr, mode).toContain(reason)
})

it('detects missing and unregistered models even in diagnostic mode', () => {
  const dir = ownedTempDir('crypto-inventory-')
  try {
    const script = join(dir, 'tools/verify-crypto.mjs')
    mkdirSync(join(dir, 'tools/lib'), { recursive: true })
    cpSync('tools/verify-crypto.mjs', script)
    for (const lib of ['owned-temp.mjs', 'contain-tmp.mjs']) cpSync(join('tools/lib', lib), join(dir, 'tools/lib', lib))
    cpSync('specs/crypto', join(dir, 'specs/crypto'), { recursive: true })
    const runDiagnostic = () => spawnSync(process.execPath, [script, '--allow-missing-tools'], {
      env: { ...process.env, PATH: '' }, encoding: 'utf8',
    })
    const extra = join(dir, 'specs/crypto/new.pv')
    writeFileSync(extra, 'query attacker(ignored).')
    expect(runDiagnostic().stderr).toContain('Unregistered proof file: new.pv')
    rmSync(extra)
    rmSync(join(dir, 'specs/crypto/treekem_epochs.spthy'))
    expect(runDiagnostic().stderr).toContain('Missing proof file: treekem_epochs.spthy')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

it('requires native tools by default and labels an explicitly partial run incomplete', () => {
  for (const flags of [[], ['--require-tools'], ['--allow-missing-tools']]) {
    const result = spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), ...flags], {
      env: { ...process.env, PATH: '' }, encoding: 'utf8',
    })
    expect(result.status).toBe(flags.includes('--allow-missing-tools') ? 0 : 1)
    expect(result.stdout).toContain('INCOMPLETE: 0 proof files verified; 10 skipped')
    expect(result.stdout).not.toContain('[verify:crypto] COMPLETE:')
  }
})
