import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, perfCounters, utf8 } from '@chronolog/canonical'
import { applicationEffectId, type JsonValue } from '@chronolog/protocol'
import type { DomainAuthorHead } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, OperationalTimeoutError, QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

async function setup(source: string, sandbox = new QuickJsSandbox(), partition: 'private' | 'public' = 'private'): Promise<{ sandbox: QuickJsSandbox; input: (over?: Partial<ReducerInvocationInput>) => ReducerInvocationInput }> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(source), [], partition)
  const input = (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: {}, cas, casPartition: 'private', readOnly: false,
    executionState: null, publicOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 200_000, ...over,
  })
  return { sandbox, input }
}

async function value(sandbox: QuickJsSandbox, input: ReducerInvocationInput): Promise<JsonValue> {
  const res = await sandbox.invoke(input)
  if (!res.ok) throw new Error(`${res.code}:${res.detail ?? ''}`)
  return res.value
}

describe('QuickJsSandbox isolation', () => {
  it('gives every invocation a pristine global environment and fresh module instances', async () => {
    const { sandbox, input } = await setup(`
      let calls = 0;
      export default {
        reduce(state, tx, ctx) {
          calls += 1;
          const seen = {
            calls,
            globalX: typeof globalThis.leakX,
            protoPolluted: ({}).polluted === true,
            mathPatched: typeof Math.leak,
            jsonPatched: JSON.leak === true,
            hostTampered: globalThis.__chronologHost && globalThis.__chronologHost.leak === true,
            topicMutated: ctx.topic('t') && ctx.topic('t').mutated === true,
          };
          globalThis.leakX = 1;
          Object.prototype.polluted = true;
          Math.leak = () => 1;
          JSON.leak = true;
          if (globalThis.__chronologHost) globalThis.__chronologHost.leak = true;
          const t = ctx.topic('t');
          let topicFreezeThrew = false;
          try { if (t) t.mutated = true; } catch (e) { topicFreezeThrew = e instanceof TypeError; }
          return { ok: true, state: { ...seen, topicFreezeThrew } };
        },
      };
    `)
    const expected = { calls: 1, globalX: 'undefined', protoPolluted: false, mathPatched: 'undefined', jsonPatched: false, hostTampered: false, topicMutated: false, topicFreezeThrew: true }
    for (let i = 0; i < 3; i++) {
      expect(await value(sandbox, input({ topics: { t: { a: 1 } } }))).toEqual({ ok: true, state: expected })
    }
  })

  it('strips non-deterministic globals, including the quickjs-ng performance clock', async () => {
    const { sandbox, input } = await setup(`
      export default {
        reduce() {
          let random = 'ok';
          try { Math.random(); } catch (e) { random = e.message; }
          return { ok: true, state: {
            date: typeof Date, dateOwn: Object.getOwnPropertyDescriptor(globalThis, 'Date'),
            intl: typeof Intl, performance: typeof performance,
            weakRef: typeof WeakRef, finalizationRegistry: typeof FinalizationRegistry,
            bigInt: String(BigInt(42) + 1n), random,
          } };
        },
      };
    `)
    expect(await value(sandbox, input())).toEqual({ ok: true, state: {
      date: 'undefined', dateOwn: { writable: false, enumerable: false, configurable: false },
      intl: 'undefined', performance: 'undefined',
      weakRef: 'undefined', finalizationRegistry: 'undefined',
      bigInt: '43', random: 'NONDETERMINISTIC_MATH_RANDOM',
    } })
  })

  it('exposes builtin host bridges only through enabled, imported builtins', async () => {
    const { sandbox, input } = await setup(`
      import { sha256 } from 'chronolog:crypto';
      export default {
        reduce() {
          return { ok: true, state: { digest: sha256('abc'), bytesDigest: sha256(new Uint8Array([97,98,99])), cas: typeof globalThis.__chronologHost.casGet } };
        },
      };
    `)
    expect(await value(sandbox, input({ builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } }))).toEqual({ ok: true, state: {
      digest: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', bytesDigest: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', cas: 'undefined',
    } })
  })
})

describe('QuickJsSandbox ctx', () => {
  const CTX_PROBE = `
    export default {
      reduce(state, tx, ctx) {
        const before = ctx.topic('t');
        return { ok: true, state: {
          frozen: Object.isFrozen(ctx),
          keys: Object.keys(ctx),
          logId: ctx.logId,
          sameTopic: ctx.topic('t') === before && ctx.topic({ toString() { return 't' } }) === before,
          topic: before, missing: ctx.topic('nope'),
          outcome: [ctx.opOutcome('a'.repeat(64)), ctx.opOutcome('b'.repeat(64)), ctx.opOutcome('c'.repeat(64))],
          lastOp: [ctx.topicLastOpId('t'), ctx.topicLastOpId('u')],
          query: ctx.query('t', { k: 1 }),
          config: ctx.config,
          tx, state,
          coercionThrows: (() => { const err = new TypeError('bad key'); try { ctx.topic({ toString() { throw err } }); return 'no-throw' } catch (e) { return e === err } })(),
        } };
      },
      query(state, input, ctx) { return { state, input, config: ctx.config } },
      describe(state, ctx) { return { described: state, config: ctx.config } },
      onConflict(state, tx, ctx, conflict) { return { ok: true, state: { conflict, op: tx.operationId } } },
    };
  `

  it('reads operation receipts and topic revisions from explicit execution state', async context => {
    const { sandbox, input } = await setup(CTX_PROBE)
    context.onTestFinished(() => sandbox.dispose())
    const out = await value(sandbox, input({
      state: { s: 1 }, payload: { p: 2 }, config: { c: 3 },
      topics: { t: { v: 1 } },
      executionState: {
        private: {
          outcomes: new Map<string, 'accepted' | 'rejected'>([['a'.repeat(64), 'accepted'], ['b'.repeat(64), 'rejected']]),
          topics: new Map<string, string>([['t', 'f'.repeat(64)]]),
        },
      },
    }))
    expect(out).toEqual({ ok: true, state: {
      frozen: true,
      keys: ['views', 'logId', 'topic', 'query', 'can', 'reject', 'opOutcome', 'topicLastOpId', 'authorLastOpId', 'authorLastOpTime', 'importLocalView', 'results', 'resultOf', 'config', 'effectId'],
      logId: 'ab'.repeat(32),
      sameTopic: true,
      topic: { v: 1 }, missing: null,
      outcome: ['accepted', 'rejected', null],
      lastOp: ['f'.repeat(64), null],
      query: { v: 1 },
      config: { c: 3 },
      tx: { ...TX, payload: { p: 2 } }, state: { s: 1 },
      coercionThrows: true,
    } })
  })

  it('takes a limit code only from QuickJS\'s own limit errors, never from an error the program words alike', async () => {
    const { sandbox, input } = await setup(`
      export default { reduce() { throw new Error('out of memory') } };
      export const memoryLimit = { reduce() { throw new Error('memory limit reached') } };
      export const deep = { reduce() { const f = n => f(n + 1) + 1; return { ok: true, state: f(0) }; } };
    `)
    expect(await sandbox.invoke(input())).toEqual({ ok: false, code: 'reducer:crash', detail: 'out of memory' })
    expect(await sandbox.invoke(input({ exportName: 'memoryLimit' }))).toEqual({ ok: false, code: 'reducer:crash', detail: 'memory limit reached' })
    expect(await sandbox.invoke(input({ exportName: 'deep' }))).toMatchObject({ ok: false, code: 'vm:stack_exhausted' })
  })

  it('binds page-log grants, views and effect identity to each invocation', async context => {
    const { sandbox, input } = await setup(`
      export default { reduce(state, tx, ctx) {
        if (!ctx.can('writer')) ctx.reject('denied');
        return { ok: true, state: [ctx.topic('t'), ctx.views, ctx.effectId('send'), ctx.effectId('send', 1)] };
      } };
    `)
    context.onTestFinished(() => sandbox.dispose())
    const request = { logId: 'ab'.repeat(32), topic: 'application', partition: 'public', author: TX.author, commandId: TX.operationId } as const
    const run = (grants: string[]) => value(sandbox, input({
      topics: { t: 3 }, interpretationContext: { version: 1 }, authorityGrants: { [TX.author]: grants },
      effectIdentity: { request, prefix: '' },
    }))
    expect(await run(['writer'])).toEqual({ ok: true, state: [
      3, { version: 1 }, applicationEffectId(request, 'send'), applicationEffectId(request, 'send', 1),
    ] })
    expect(await run([])).toMatchObject({ ok: false, code: 'denied' })
  })

  it('restricts nested control queries to public heads, outcomes and views', async () => {
    const { sandbox, input } = await setup(`
      export default { query(state, payload, ctx) {
        const reads = [ctx.topicLastOpId('t'), ctx.authorLastOpId('a'), ctx.authorLastOpTime('a'), ctx.opOutcome('x'), ctx.views];
        return payload ? reads : [reads, ctx.query('$builders', true)];
      } };
    `, new QuickJsSandbox(), 'public')
    try {
      expect(await value(sandbox, input({
        method: 'query', topicBindings: { $builders: { module: 'app/m' } },
        interpretationContext: 'private', publicInterpretationContext: 'public',
        executionState: {
          public: { authors: new Map<string, DomainAuthorHead>([['a', { opId: 'pub', authorTimestampMs: 1 }]]) },
          private: {
            authors: new Map<string, DomainAuthorHead>([['a', { opId: 'priv', authorTimestampMs: 2 }]]),
            topics: new Map<string, string>([['t', 'priv']]),
            outcomes: new Map<string, 'accepted'>([['x', 'accepted']]),
          },
        },
      }))).toEqual([['priv', 'priv', 2, 'accepted', 'private'], [null, 'pub', 1, null, 'public']])
    } finally { sandbox.dispose() }
  })

  it('reads domain heads and refuses unavailable history even when an in-memory view has an outcome', async context => {
    const { sandbox, input } = await setup(`
      export default { query(state, payload, ctx) {
        const read = fn => { try { return fn(); } catch (error) { return error.message.split(':')[0]; } };
        const author = '${'ab'.repeat(32)}';
        return [read(() => ctx.topicLastOpId('t')), read(() => ctx.authorLastOpId(author)),
          read(() => ctx.authorLastOpTime(author)), read(() => ctx.opOutcome('x'))];
      } };
    `)
    context.onTestFinished(() => sandbox.dispose())
    const invoke = (known: boolean) => value(sandbox, input({
      method: 'query',
      executionState: { public: { outcomes: new Map<string, 'accepted'>([['x', 'accepted']]) } },
      foldHeads: {
        known,
        topics: new Map<string, string>(known ? [['t', 'fact']] : []),
        // Author heads are keyed by principal id (`authorHeadKey`)
        authors: new Map<string, DomainAuthorHead>(known ? [['ab'.repeat(32), { opId: 'fact', authorTimestampMs: 42 }]] : []),
      },
    }))
    expect(await invoke(true)).toEqual(['fact', 'fact', 42, 'op_outcome'])
    expect(await invoke(false)).toEqual(['fold_heads', 'fold_heads', 'fold_heads', 'op_outcome'])
  })

  it('passes query/describe/onConflict arguments in their documented positions', async () => {
    const { sandbox, input } = await setup(CTX_PROBE)
    expect(await value(sandbox, input({ method: 'query', state: 1, payload: { q: 2 }, config: 'c' }))).toEqual({ state: 1, input: { q: 2 }, config: 'c' })
    expect(await value(sandbox, input({ method: 'describe', state: 7 }))).toEqual({ described: 7, config: null })
    expect(await value(sandbox, input({ method: 'onConflict', conflict: { code: 'x' } }))).toEqual({ ok: true, state: { conflict: { code: 'x' }, op: 'op' } })
  })

  it('distinguishes intentional ctx.reject() from uncaught reducer crashes and enforces deepFreeze + strict JSON output', async () => {
    const { sandbox, input } = await setup(`
      export default { reduce() { throw new RangeError('boom') } };
      export const zero = 0;
      export const nothing = null;
      export const undef = undefined;
      export const rejecter = { reduce(s, tx, ctx) { ctx.reject('insufficient_funds', 'need 50'); } };
      export const mutator = { reduce(state) { state.nested.x = 99; return { ok: true, state }; } };
      export const badNaN = { reduce() { return { ok: true, state: { balance: NaN } }; } };
      export const badMap = { reduce() { return { ok: true, state: { items: new Map([['a', 1]]) } }; } };
    `)
    expect(await sandbox.invoke(input({ method: 'query' }))).toEqual({ ok: false, code: 'vm:missing_method:query' })
    for (const exportName of ['zero', 'nothing', 'undef']) {
      expect(await sandbox.invoke(input({ exportName }))).toEqual({ ok: false, code: 'vm:missing_method:reduce' })
    }
    const missingExport = await sandbox.invoke(input({ exportName: 'absent' }))
    expect(missingExport.ok ? null : missingExport.code).toBe('vm:module_load_error')
    expect(await sandbox.invoke(input())).toMatchObject({ ok: false, code: 'reducer:crash', detail: expect.stringContaining('boom') })
    expect(await sandbox.invoke(input({ exportName: 'rejecter' }))).toEqual({ ok: true, value: { ok: false, code: 'insufficient_funds', detail: 'need 50' } })
    expect(await sandbox.invoke(input({ exportName: 'mutator', state: { nested: { x: 1 } } }))).toMatchObject({ ok: false, code: 'reducer:crash' })
    expect(await sandbox.invoke(input({ exportName: 'badNaN' }))).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: expect.stringContaining('$.state.balance') })
    expect(await sandbox.invoke(input({ exportName: 'badMap' }))).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: expect.stringContaining('$.state.items') })
  })

  it('exposes deterministic hmacSha256 and verifyP256 on chronolog:crypto (crypto@5)', async () => {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const pubHex = bytesToHex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)))
    const msg = 'passkey-assertion-v1'
    const sigHex = bytesToHex(new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.privateKey,
      utf8(msg) as Uint8Array<ArrayBuffer>,
    )))
    const { sandbox, input } = await setup(`
      import { hmacSha256, verifyP256 } from 'chronolog:crypto';
      export default {
        reduce(_state, tx) {
          const { pubHex, msg, sigHex } = tx.payload;
          return {
            ok: true,
            state: {
              mac: hmacSha256('4a656665', 'what do ya want for nothing?'),
              valid: verifyP256(pubHex, msg, sigHex, 'compact'),
              invalid: verifyP256(pubHex, msg + '!', sigHex, 'compact'),
              wrongFormat: verifyP256(pubHex, msg, sigHex, 'der'),
              noFormat: verifyP256(pubHex, msg, sigHex),
            },
          };
        },
      };
    `)
    expect(await value(sandbox, input({ builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, payload: { pubHex, msg, sigHex } }))).toEqual({
      ok: true,
      state: {
        mac: '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
        valid: true,
        invalid: false,
        wrongFormat: false,
        noFormat: false,
      },
    })
  })
})

describe('QuickJsSandbox signature verification memo', () => {
  it('verifies a signature once across calls and invocations, with identical results and fuel', async () => {
    const { signMLDSA65Sync, mldsa65PublicKeyFromSeedSync } = await import('@chronolog/crypto')
    const seed = new Uint8Array(32).fill(7)
    const pub = bytesToHex(mldsa65PublicKeyFromSeedSync(seed))
    const msg = `attestation-${Math.random()}`
    const sig = bytesToHex(signMLDSA65Sync(seed, utf8(msg)))
    const { input } = await setup(`
      import { verifyMLDSA65 } from 'chronolog:crypto';
      export default {
        reduce(_state, tx) {
          const { pub, msg, sig } = tx.payload;
          return { ok: true, state: [verifyMLDSA65(pub, msg, sig), verifyMLDSA65(pub, msg, sig), verifyMLDSA65(pub, msg + '!', sig), verifyMLDSA65(pub, msg + '!', sig)] };
        },
      };
    `)
    const call = input({ builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, payload: { pub, msg, sig } })
    const run = (perfCounters()['mldsa65.verify'] ?? 0)
    const first = await new QuickJsSandbox().invoke(call)
    expect(first).toMatchObject({ ok: true, value: { state: [true, true, false, false] } })
    // Two distinct (key, signature, message) triples were verified; every repeat was remembered.
    expect((perfCounters()['mldsa65.verify'] ?? 0) - run).toBe(2)
    const second = await new QuickJsSandbox().invoke(call)
    expect(second).toEqual(first)
    expect((perfCounters()['mldsa65.verify'] ?? 0) - run).toBe(2)
    // A result the platform verified first is what the synchronous builtin then reads.
    const { verifyMLDSA65Sync, clearMLDSA65Memo } = await import('@chronolog/protocol')
    clearMLDSA65Memo()
    expect(verifyMLDSA65Sync(hexToBytes(pub), utf8(msg), hexToBytes(sig))).toBe(true)
    const warmed = perfCounters()['mldsa65.verify'] ?? 0
    expect(await new QuickJsSandbox().invoke(call)).toEqual(first)
    expect((perfCounters()['mldsa65.verify'] ?? 0) - warmed).toBe(1)
  })

  it('verifies a Uint8Array message as its bytes, and throws crypto:message_invalid for a message that is neither a string nor bytes', async () => {
    const { signMLDSA65Sync, mldsa65PublicKeyFromSeedSync } = await import('@chronolog/crypto')
    const seed = new Uint8Array(32).fill(9)
    const pub = bytesToHex(mldsa65PublicKeyFromSeedSync(seed))
    // Bytes that are not valid UTF-8, so no string could stand for them
    const msg = Uint8Array.from([0xff, 0x00, 0x80, 0x7f, 0xc3, 0x28, 1, 2, 3])
    const sig = bytesToHex(signMLDSA65Sync(seed, msg))
    const { input } = await setup(`
      import { verifyMLDSA65 } from 'chronolog:crypto';
      export default {
        reduce(_state, tx) {
          const { pub, msg, sig, shape } = tx.payload;
          const bytes = Uint8Array.from(msg);
          const tampered = Uint8Array.from(msg); tampered[0] ^= 1;
          const throws = (message) => { try { verifyMLDSA65(pub, message, sig); return 'returned'; } catch (e) { return String(e && e.message); } };
          if (shape === 'object') return { ok: true, state: [throws({ 0: msg[0] }), throws(msg), throws(null), throws(7)] };
          return { ok: true, state: [verifyMLDSA65(pub, bytes, sig), verifyMLDSA65(pub, tampered, sig), verifyMLDSA65(pub, bytes.subarray(1), sig)] };
        },
      };
    `)
    const call = (shape: string) => input({ builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, payload: { pub, msg: [...msg], sig, shape } })
    expect(await new QuickJsSandbox().invoke(call('bytes'))).toMatchObject({ ok: true, value: { state: [true, false, false] } })
    // An object, a plain array, null and a number: the same error on every run, never `false`
    const invalid = ['crypto:message_invalid', 'crypto:message_invalid', 'crypto:message_invalid', 'crypto:message_invalid']
    expect(await new QuickJsSandbox().invoke(call('object'))).toMatchObject({ ok: true, value: { state: invalid } })
    expect(await new QuickJsSandbox().invoke(call('object'))).toMatchObject({ ok: true, value: { state: invalid } })
  })

  it('takes a Uint8Array message to hmacSha256 and verifyP256 as its bytes, and throws crypto:message_invalid for one that is neither a string nor bytes', async () => {
    const { createHmac, generateKeyPairSync, sign } = await import('node:crypto')
    // RFC 4231 test case 3: key 20 x 0xaa, data 50 x 0xdd (not UTF-8)
    const hmacKey = 'aa'.repeat(20)
    const data = new Array<number>(50).fill(0xdd)
    const vector = '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'
    expect(createHmac('sha256', Buffer.from(hmacKey, 'hex')).update(Uint8Array.from(data)).digest('hex')).toBe(vector)
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    const jwk = publicKey.export({ format: 'jwk' })
    const pub = '04' + Buffer.from(jwk.x!, 'base64url').toString('hex') + Buffer.from(jwk.y!, 'base64url').toString('hex')
    const msg = [0xff, 0x00, 0x80, 0x7f, 0xc3, 0x28, 1, 2, 3]
    const compact = sign('sha256', Uint8Array.from(msg), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex')
    const der = sign('sha256', Uint8Array.from(msg), privateKey).toString('hex')
    const { input } = await setup(`
      import { hmacSha256, verifyP256 } from 'chronolog:crypto';
      export default {
        reduce(_state, tx) {
          const { hmacKey, data, pub, msg, compact, der, shape } = tx.payload;
          const bytes = Uint8Array.from(msg);
          const tampered = Uint8Array.from(msg); tampered[0] ^= 1;
          const throws = (call) => { try { call(); return 'returned'; } catch (e) { return String(e && e.message); } };
          if (shape === 'invalid') return { ok: true, state: [{ 0: 1 }, msg, null, 7].flatMap(m => [throws(() => hmacSha256(hmacKey, m)), throws(() => verifyP256(pub, m, compact, 'compact'))]) };
          return { ok: true, state: [
            hmacSha256(hmacKey, Uint8Array.from(data)), hmacSha256(hmacKey, Uint8Array.from(data).subarray(1)),
            verifyP256(pub, bytes, compact, 'compact'), verifyP256(pub, bytes, der, 'der'), verifyP256(pub, tampered, compact, 'compact'),
          ] };
        },
      };
    `)
    const call = (shape: string) => input({ builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, payload: { hmacKey, data, pub, msg, compact, der, shape } })
    const shorter = createHmac('sha256', Buffer.from(hmacKey, 'hex')).update(Uint8Array.from(data.slice(1))).digest('hex')
    expect(await new QuickJsSandbox().invoke(call('bytes'))).toMatchObject({ ok: true, value: { state: [vector, shorter, true, true, false] } })
    // An object, a plain array, null and a number: the same error from both, on every run
    const invalid = new Array<string>(8).fill('crypto:message_invalid')
    expect(await new QuickJsSandbox().invoke(call('invalid'))).toMatchObject({ ok: true, value: { state: invalid } })
    expect(await new QuickJsSandbox().invoke(call('invalid'))).toMatchObject({ ok: true, value: { state: invalid } })
  })
})

describe('QuickJsSandbox deterministic fuel', () => {
  const BURN = `
    function burn() { let s = 0; for (let i = 0; i < 200000; i++) s += i; return s; }
    export const burner = { query() { return burn(); } };
    export const once = { reduce(_s, _tx, ctx) { return { ok: true, state: ctx.query('$burn', {}) }; } };
    export const twice = { reduce(_s, _tx, ctx) { ctx.query('$burn', {}); return { ok: true, state: ctx.query('$burn', {}) }; } };
    export const own = { reduce() { return { ok: true, state: burn() }; } };
    export const hashLoop = { reduce() {
      const big = 'x'.repeat(1 << 20);
      try { for (let i = 0; i < 50; i++) sha256(big); } catch { /* cannot buy more fuel */ }
      return { ok: true, state: 'escaped' };
    } };
  `.replace('export const hashLoop', "import { sha256 } from 'chronolog:crypto';\n    export const hashLoop")
  const bindings = { $burn: { module: 'app/m', export: 'burner' } }

  async function minimalFuel(sandbox: QuickJsSandbox, input: (over?: Partial<ReducerInvocationInput>) => ReducerInvocationInput, exportName: string): Promise<number> {
    let lo = 1
    let hi = 200_000
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2)
      const res = await sandbox.invoke(input({ exportName, maxFuel: mid, topicBindings: bindings, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } }))
      if (res.ok) hi = mid
      else {
        expect(res).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
        lo = mid + 1
      }
    }
    return lo
  }

  it('shares one budget across nested ctx.query() calls and charges memo hits their original cost', async () => {
    const { sandbox, input } = await setup(BURN)
    const once = await minimalFuel(sandbox, input, 'once')
    expect(once).toBeGreaterThan(10)
    // The second nested call is a memo hit; it must still cost what computing it costs.
    expect(await sandbox.invoke(input({ exportName: 'twice', maxFuel: once, topicBindings: bindings, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } }))).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    const twice = await minimalFuel(sandbox, input, 'twice')
    expect(twice).toBeGreaterThan(once + Math.floor(once / 2))
    // Same thresholds on a cold sandbox (empty memo, fresh runtimes): fuel never depends on local history.
    const cold = await setup(BURN)
    expect(await minimalFuel(cold.sandbox, cold.input, 'twice')).toBe(twice)
    expect(await minimalFuel(cold.sandbox, cold.input, 'once')).toBe(once)
    expect(await minimalFuel(cold.sandbox, cold.input, 'own')).toBe(await minimalFuel(sandbox, input, 'own'))
  })

  it('memoizes only nested queries that read nothing beyond their arguments', async () => {
    const { sandbox, input } = await setup(`
      export const pure = { query(state, q) { return (state || 0) + q.n; } };
      export const reads = { query(state, q, ctx) { return ctx.topic('other') + q.n; } };
      export const ask = { reduce(_s, tx, ctx) { return { ok: true, state: [ctx.query('$pure', { n: 1 }), ctx.query('$reads', { n: 1 })] }; } };
    `)
    const topicBindings = { $pure: { module: 'app/m', export: 'pure' }, $reads: { module: 'app/m', export: 'reads' } }
    const run = (other: number, pure: number): Promise<JsonValue> => value(sandbox, input({ exportName: 'ask', topicBindings, topics: { $pure: pure, other } }))
    const before = perfCounters()['vm.query.memo'] ?? 0
    expect(await run(10, 1)).toEqual({ ok: true, state: [2, 11] })
    // The impure query sees the changed topic; the pure one is replayed from the memo.
    expect(await run(20, 1)).toEqual({ ok: true, state: [2, 21] })
    expect((perfCounters()['vm.query.memo'] ?? 0) - before).toBe(1)
    // A different argument state is a different key.
    expect(await run(20, 5)).toEqual({ ok: true, state: [6, 21] })
  })

  it('charges host bridges by bytes, and a caught exhaustion still ends the call as vm:fuel_exhausted', async () => {
    const { sandbox, input } = await setup(BURN)
    expect(await sandbox.invoke(input({ exportName: 'hashLoop', maxFuel: 500, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } })))
      .toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    expect(await value(sandbox, input({ exportName: 'hashLoop', maxFuel: 5_000, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } })))
      .toEqual({ ok: true, state: 'escaped' })
  })

  it('makes fuel exhaustion uncatchable: no catch, finally, retry loop or promise handler observes or outlives it', async () => {
    const { sandbox, input } = await setup(`
      import { sha256 } from 'chronolog:crypto';
      const spin = () => { let x = 0; while (true) x++; };
      export const caught = { reduce() { try { spin(); } catch (e) { sha256('c'); return { ok: true, state: 'caught' }; } } };
      export const fin = { reduce() { try { spin(); } finally { sha256('f'); return { ok: true, state: 'finally' }; } } };
      export const retry = { reduce() { let n = 0; for (;;) { try { spin(); } catch { n++; if (n > 3) return { ok: true, state: n }; } } } };
      export const rejectInCatch = { reduce() { try { spin(); } catch { return { ok: false, code: 'app:chose' }; } } };
      export const nested = { reduce(_s, _tx, ctx) { try { ctx.query('$spin', {}); } catch { /* cannot buy more fuel */ } return { ok: true, state: 'escaped' }; } };
      export const spinQuery = { query() { try { spin(); } catch { return 'caught-inside'; } } };
      export const asyncFn = { async reduce() { try { spin(); } catch { return { ok: true, state: 'async' }; } } };
      export const handler = { reduce() { Promise.resolve().then(spin, spin); return { ok: true, state: 'scheduled' }; } };
    `)
    const topicBindings = { $spin: { module: 'app/m', export: 'spinQuery' } }
    const builtins = { 'chronolog:crypto': CRYPTO_BUILTIN_ID }
    for (const exportName of ['caught', 'fin', 'retry', 'rejectInCatch', 'nested', 'asyncFn']) {
      for (const maxFuel of [1, 50, 2_000]) {
        const hashed = perfCounters()['sha256Sync'] ?? 0
        expect(await sandbox.invoke(input({ exportName, maxFuel, topicBindings, builtins })), exportName).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
        // The catch and finally blocks never ran: their host call is never made. (A nested
        // query hashes its memo key on the host, so only the direct cases count.)
        if (exportName === 'caught' || exportName === 'fin') expect((perfCounters()['sha256Sync'] ?? 0) - hashed, exportName).toBe(0)
      }
    }
    // Promise jobs never run: a handler cannot spend fuel or act after the reducer returned.
    expect(await value(sandbox, input({ exportName: 'handler', maxFuel: 5_000, builtins }))).toEqual({ ok: true, state: 'scheduled' })
  })

  it('applies the wall-clock watchdog only to local reads, never to consensus calls', async () => {
    const sandbox = new QuickJsSandbox({ watchdogMs: 1 })
    const { input } = await setup(`
      export default { query() { let s = 0; for (let i = 0; i < 3000000; i++) s += i % 7; return s; } };
    `, sandbox)
    const consensus = input({ method: 'query', readOnly: true, maxFuel: 1_000_000 })
    expect((await sandbox.invoke(consensus)).ok).toBe(true)
    await expect(sandbox.invoke({ ...consensus, local: true })).rejects.toBeInstanceOf(OperationalTimeoutError)
  })
})
