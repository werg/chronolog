import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { mayAll } from './who-may.fixture.js'
import { oneProgram } from './std/one-program.fixture.js'

const ADMIN = 'ab'.repeat(1952), ANN = 'cd'.repeat(1952), BEN = 'ef'.repeat(1952)
const WRITER = ['read', 'write']

/** A book of accounts: `send` applies a command and says `ok` or why not, `balances` what each account has and may spend. */
async function book() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  let state: JsonValue = null, seq = 0
  const send = async (author: string, command: string, args: Record<string, JsonValue>, atMs = 1): Promise<string> => {
    const opId = (++seq).toString(16).padStart(64, '0'), payload = { command, arguments: args }
    const res = await sandbox.invoke({
      imports, builtins: {}, moduleSpecifier: 'chronolog/accounts', exportName: 'doubleEntryAccounts', method: 'reduce', logId: '12'.repeat(32), state, payload, topics: {},
      tx: { logId: '12'.repeat(32), author, authorTimestampMs: atMs, operationId: opId, opId, updates: [{ topic: 't', input: payload }], updateIndex: 0, visibility: 'public' },
      topic: 't', whoMay: mayAll({ [ADMIN]: [...WRITER, 'bind'], [ANN]: WRITER, [BEN]: WRITER }), cas, casPartition: 'public', readOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
    })
    if (!res.ok) return res.code
    const out = res.value as { ok: boolean; code?: string; state?: JsonValue }
    if (out.ok) state = out.state!
    return out.ok ? 'ok' : out.code!
  }
  const balance = (id: string) => (state as { accounts: Record<string, { balance: number }> }).accounts[id]!.balance
  const pay = (author: string, from: string, to: string, amount: number, atMs?: number) =>
    send(author, 'post', { postings: [{ account: from, delta: -amount }, { account: to, delta: amount }] }, atMs)
  expect(await send(ADMIN, 'createAccount', { id: 'bank', allowNegative: true })).toBe('ok')
  expect(await send(ANN, 'createAccount', { id: 'ann' })).toBe('ok')
  expect(await send(BEN, 'createAccount', { id: 'ben' })).toBe('ok')
  expect(await pay(ADMIN, 'bank', 'ann', 100)).toBe('ok')
  return { send, pay, balance }
}

it('pays only what an account has, only for its owner, and only in balance', async () => {
  const { send, pay, balance } = await book()
  expect(await pay(ANN, 'ann', 'ben', 101)).toBe('accounts:insufficient_funds')
  expect(await pay(BEN, 'ann', 'ben', 1)).toBe('accounts:owner_required')
  expect(await send(ANN, 'post', { postings: [{ account: 'ann', delta: -1 }, { account: 'ben', delta: 2 }] })).toBe('accounts:unbalanced')
  expect(await pay(ANN, 'ann', 'ben', 100)).toBe('ok')
  expect([balance('ann'), balance('ben')]).toEqual([0, 100])
})

it('what a hold reserves cannot be spent until it ends, and is paid out once', async () => {
  const { send, pay, balance } = await book()
  expect(await send(ANN, 'hold', { holdId: 'h', from: 'ann', to: 'ben', amount: 80, expiresAtMs: 10 })).toBe('ok')
  expect(await pay(ANN, 'ann', 'ben', 21, 9)).toBe('accounts:insufficient_funds')
  expect(await send(BEN, 'captureHold', { holdId: 'h' })).toBe('admin_or_creator_required')
  expect(await send(ANN, 'captureHold', { holdId: 'h' }, 10)).toBe('accounts:hold_expired')
  expect(await send(ANN, 'captureHold', { holdId: 'h', amount: 81 })).toBe('accounts:invalid_amount')
  expect(await send(ANN, 'captureHold', { holdId: 'h' }, 9)).toBe('ok')
  expect(await send(ANN, 'captureHold', { holdId: 'h' }, 9)).toBe('accounts:hold_not_active')
  expect([balance('ann'), balance('ben')]).toEqual([20, 80])
})

it('an allowance is spent by whom it was granted to, up to its amount', async () => {
  const { send, pay, balance } = await book()
  const spend = (author: string, amount: number) => send(author, 'spendFromAllowance', { allowanceId: 'a', toAccount: 'ben', amount })
  expect(await send(ADMIN, 'grantAllowance', { allowanceId: 'a', fromAccount: 'ann', grantee: BEN, amount: 60 })).toBe('ok')
  expect(await pay(ANN, 'ann', 'ben', 41)).toBe('accounts:insufficient_funds')
  expect(await spend(ANN, 1)).toBe('accounts:grantee_required')
  expect(await spend(BEN, 50)).toBe('ok')
  expect(await spend(BEN, 11)).toBe('accounts:allowance_exceeded')
  expect([balance('ann'), balance('ben')]).toEqual([50, 50])
})

it('only whoever may bind gives allowances, takes them back, and opens an account that may go below zero', async () => {
  const { send } = await book(), program = await oneProgram('chronolog/accounts', 'doubleEntryAccounts')
  try {
    // The log asks for these before the program runs
    expect((await program.describe()).commands.filter(({ needs }) => needs === 'bind').map(({ name }) => name).sort()).toEqual(['grantAllowance', 'reclaimAllowance'])
  } finally { program.dispose() }
  expect(await send(ANN, 'createAccount', { id: 'mint', allowNegative: true })).toBe('AUTHORITY_ASK:bind@topic:t')
  expect(await send(ANN, 'createAccount', { id: 'mint' })).toBe('ok')
})

it('with `policy.word`, whoever holds that word is above the accounts, and `bind` alone is not', async () => {
  const program = await oneProgram('chronolog/accounts', 'doubleEntryAccounts', { [ADMIN]: [...WRITER, 'bind'], [ANN]: [...WRITER, 'app.books'], [BEN]: WRITER })
  const config = { policy: { word: 'app.books' } }, refused = 'AUTHORITY_ASK:app.books@topic:t'
  let state: JsonValue = null
  const send = async (author: string, command: string, args: Record<string, JsonValue>) => {
    const out = await program.asked(author, command, { command, arguments: args }, { state, config })
    if (out.ok) state = out.state!
    return out.ok ? 'ok' : out.code!
  }
  const take = (author: string) => send(author, 'post', { postings: [{ account: 'ben', delta: -1 }, { account: 'mint', delta: 1 }] })
  const allow = (author: string) => send(author, 'grantAllowance', { allowanceId: 'a', fromAccount: 'mint', grantee: BEN, amount: 5 })
  try {
    expect(await send(BEN, 'createAccount', { id: 'ben' })).toBe('ok')
    expect(await send(ADMIN, 'createAccount', { id: 'mint', allowNegative: true })).toBe(refused)
    expect(await send(ANN, 'createAccount', { id: 'mint', allowNegative: true })).toBe('ok')
    // Somebody else's account: only its owner and who is above may take from it
    expect(await take(ADMIN)).toBe('accounts:owner_required')
    expect(await take(ANN)).toBe('accounts:insufficient_funds')
    expect(await allow(ADMIN)).toBe(refused)
    expect(await allow(ANN)).toBe('ok')
    expect(await send(ADMIN, 'reclaimAllowance', { allowanceId: 'a' })).toBe(refused)
    expect(await send(ANN, 'reclaimAllowance', { allowanceId: 'a' })).toBe('ok')
  } finally { program.dispose() }
})
