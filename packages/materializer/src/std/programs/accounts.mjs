import { componentProgram } from 'chronolog/reducer';
import { getOwn } from '../../../../canonical/src/own-key.ts';
function hasCap(ctx, cap, author) {
  return ctx.can(cap, author);
}

/** Ids are data: none is found that was not put there, `constructor` neither. */
const byId = entries => Object.assign(Object.create(null), entries);

function normalizeState(state) {
  const s = state && typeof state === 'object' ? state : {};
  return {
    accounts: byId(s.accounts),
    holds: byId(s.holds),
    allowances: byId(s.allowances),
    entries: Array.isArray(s.entries) ? s.entries.slice() : [],
  };
}

function reservedAmount(state, accountId, ctx) {
  let reserved = 0;
  for (const h of Object.values(state.holds)) {
    if (h.status === 'active' && h.from === accountId && (h.expiresAtMs === null || ctx.before(h.expiresAtMs))) {
      reserved += h.amount;
    }
  }
  for (const a of Object.values(state.allowances)) {
    if (a.status === 'active' && a.fromAccount === accountId && (a.expiresAtMs === null || ctx.before(a.expiresAtMs))) {
      reserved += a.remaining;
    }
  }
  return reserved;
}

function availableBalance(state, accountId, ctx) {
  const acct = getOwn(state.accounts, accountId);
  if (!acct) return 0;
  return acct.balance - reservedAmount(state, accountId, ctx);
}

/**
 * Deterministic double-entry accounts with:
 * - Balanced integer postings (sum === 0) and per-account non-negative invariants
 * - Expiring holds/escrows (released once `expiresAtMs` has come)
 * - Offline Escrow CRDT allowances (grantee spends autonomously offline up to reserved quota)
 */
export const doubleEntryAccountsComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeState(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const isAdmin = hasCap(ctx, 'administrator', tx.author);
    const isWriter = tx.guest !== undefined || isAdmin || hasCap(ctx, 'writer', tx.author);
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'post';

    if (action === 'createAccount') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : null;
      if (!id) return { ok: false, code: 'accounts:invalid_account_id' };
      if (Object.hasOwn(cur.accounts, id)) return { ok: false, code: 'accounts:account_exists' };
      const allowNegative = input.allowNegative === true;
      if (allowNegative && !isAdmin) return { ok: false, code: 'admin_required' };
      cur.accounts[id] = {
        id,
        currency: typeof input.currency === 'string' && input.currency.length > 0 ? input.currency : 'USD',
        balance: 0,
        allowNegative,
        owner: typeof input.owner === 'string' ? input.owner : tx.author,
      };
      return { ok: true, state: cur, events: [{ topic: 'accounts.account_created', payload: { id } }] };
    }

    if (action === 'post') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (!Array.isArray(input.postings) || input.postings.length < 2) return { ok: false, code: 'accounts:postings_required' };
      let sum = 0;
      const currencies = new Set();
      const deltas = byId();
      for (const p of input.postings) {
        if (!p || typeof p.account !== 'string' || !Number.isSafeInteger(p.delta) || p.delta === 0) {
          return { ok: false, code: 'accounts:invalid_posting' };
        }
        const acct = getOwn(cur.accounts, p.account);
        if (!acct) return { ok: false, code: 'accounts:account_not_found', detail: p.account };
        currencies.add(acct.currency);
        sum += p.delta;
        deltas[p.account] = (getOwn(deltas, p.account) || 0) + p.delta;
      }
      if (currencies.size !== 1) return { ok: false, code: 'accounts:currency_mismatch' };
      if (sum !== 0) return { ok: false, code: 'accounts:unbalanced' };
      for (const [acctId, delta] of Object.entries(deltas)) {
        const acct = getOwn(cur.accounts, acctId);
        if (delta < 0 && !isAdmin && acct.owner !== tx.author) {
          return { ok: false, code: 'accounts:owner_required', detail: acctId };
        }
        const nextBalance = acct.balance + delta;
        if (!Number.isSafeInteger(nextBalance)) return { ok: false, code: 'accounts:balance_overflow', detail: acctId };
        if (!acct.allowNegative && availableBalance(cur, acctId, ctx) + delta < 0) {
          return { ok: false, code: 'accounts:insufficient_funds', detail: acctId };
        }
      }
      for (const [acctId, delta] of Object.entries(deltas)) {
        cur.accounts[acctId] = { ...cur.accounts[acctId], balance: cur.accounts[acctId].balance + delta };
      }
      const entry = {
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: typeof input.memo === 'string' ? input.memo : '',
        postings: input.postings.map(p => ({ account: p.account, delta: p.delta })),
      };
      cur.entries = cur.entries.concat([entry]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'accounts.posted', payload: { opId: tx.opId } }] };
    }

    if (action === 'hold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const holdId = typeof input.holdId === 'string' && input.holdId.length > 0 ? input.holdId : tx.opId;
      if (Object.hasOwn(cur.holds, holdId)) return { ok: false, code: 'accounts:hold_exists' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, code: 'accounts:invalid_amount' };
      const fromAcct = getOwn(cur.accounts, input.from);
      const toAcct = getOwn(cur.accounts, input.to);
      if (!fromAcct || !toAcct) return { ok: false, code: 'accounts:account_not_found' };
      if (!isAdmin && fromAcct.owner !== tx.author) return { ok: false, code: 'accounts:owner_required', detail: fromAcct.id };
      if (fromAcct.currency !== toAcct.currency) return { ok: false, code: 'accounts:currency_mismatch' };
      if (!fromAcct.allowNegative && availableBalance(cur, fromAcct.id, ctx) < amount) {
        return { ok: false, code: 'accounts:insufficient_funds', detail: fromAcct.id };
      }
      const expiresAtMs = input.expiresAtMs === undefined || input.expiresAtMs === null ? null : Number(input.expiresAtMs);
      if (expiresAtMs !== null && !Number.isSafeInteger(expiresAtMs)) return { ok: false, code: 'accounts:invalid_expiry' };
      if (expiresAtMs !== null) ctx.deadline(expiresAtMs);
      cur.holds[holdId] = {
        holdId,
        from: fromAcct.id,
        to: toAcct.id,
        amount,
        expiresAtMs,
        status: 'active',
        createdBy: tx.author,
        createdAtMs: nowMs,
      };
      return { ok: true, state: cur, events: [{ topic: 'accounts.hold_created', payload: { holdId, amount } }] };
    }

    if (action === 'captureHold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const h = getOwn(cur.holds, input.holdId);
      if (!h || h.status !== 'active') return { ok: false, code: 'accounts:hold_not_active' };
      if (!isAdmin && h.createdBy !== tx.author) return { ok: false, code: 'admin_or_creator_required' };
      if (h.expiresAtMs !== null && !ctx.before(h.expiresAtMs)) return { ok: false, code: 'accounts:hold_expired' };
      const captureAmt = input.amount === undefined ? h.amount : Number(input.amount);
      if (!Number.isSafeInteger(captureAmt) || captureAmt <= 0 || captureAmt > h.amount) {
        return { ok: false, code: 'accounts:invalid_amount' };
      }
      if (!Number.isSafeInteger(cur.accounts[h.from].balance - captureAmt) || !Number.isSafeInteger(cur.accounts[h.to].balance + captureAmt)) {
        return { ok: false, code: 'accounts:balance_overflow' };
      }
      cur.accounts[h.from] = { ...cur.accounts[h.from], balance: cur.accounts[h.from].balance - captureAmt };
      cur.accounts[h.to] = { ...cur.accounts[h.to], balance: cur.accounts[h.to].balance + captureAmt };
      cur.holds[h.holdId] = { ...h, status: 'captured', capturedAmount: captureAmt };
      cur.entries = cur.entries.concat([{
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: 'capture:' + h.holdId,
        postings: [{ account: h.from, delta: -captureAmt }, { account: h.to, delta: captureAmt }],
      }]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'accounts.hold_captured', payload: { holdId: h.holdId, amount: captureAmt } }] };
    }

    if (action === 'releaseHold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const h = getOwn(cur.holds, input.holdId);
      if (!h || h.status !== 'active') return { ok: false, code: 'accounts:hold_not_active' };
      if (!isAdmin && h.createdBy !== tx.author) return { ok: false, code: 'admin_or_creator_required' };
      cur.holds[h.holdId] = { ...h, status: 'released' };
      return { ok: true, state: cur, events: [{ topic: 'accounts.hold_released', payload: { holdId: h.holdId } }] };
    }

    if (action === 'grantAllowance') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const allowanceId = typeof input.allowanceId === 'string' && input.allowanceId.length > 0 ? input.allowanceId : tx.opId;
      if (Object.hasOwn(cur.allowances, allowanceId)) return { ok: false, code: 'accounts:allowance_exists' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, code: 'accounts:invalid_amount' };
      const fromAcct = getOwn(cur.accounts, input.fromAccount);
      if (!fromAcct) return { ok: false, code: 'accounts:account_not_found' };
      if (typeof input.grantee !== 'string' || input.grantee.length === 0) return { ok: false, code: 'accounts:invalid_grantee' };
      if (!fromAcct.allowNegative && availableBalance(cur, fromAcct.id, ctx) < amount) {
        return { ok: false, code: 'accounts:insufficient_funds', detail: fromAcct.id };
      }
      const expiresAtMs = input.expiresAtMs === undefined || input.expiresAtMs === null ? null : Number(input.expiresAtMs);
      if (expiresAtMs !== null && !Number.isSafeInteger(expiresAtMs)) return { ok: false, code: 'accounts:invalid_expiry' };
      if (expiresAtMs !== null) ctx.deadline(expiresAtMs);
      cur.allowances[allowanceId] = {
        allowanceId,
        fromAccount: fromAcct.id,
        grantee: input.grantee,
        granted: amount,
        remaining: amount,
        expiresAtMs,
        status: 'active',
        grantedBy: tx.author,
        grantedAtMs: nowMs,
      };
      return { ok: true, state: cur, events: [{ topic: 'accounts.allowance_granted', payload: { allowanceId, grantee: input.grantee, amount } }] };
    }

    if (action === 'spendFromAllowance') {
      const al = getOwn(cur.allowances, input.allowanceId);
      if (!al || al.status !== 'active') return { ok: false, code: 'accounts:allowance_not_active' };
      if (al.grantee !== tx.author && !isAdmin) return { ok: false, code: 'accounts:grantee_required' };
      if (al.expiresAtMs !== null && !ctx.before(al.expiresAtMs)) return { ok: false, code: 'accounts:allowance_expired' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0 || amount > al.remaining) {
        return { ok: false, code: 'accounts:allowance_exceeded' };
      }
      const toAcct = getOwn(cur.accounts, input.toAccount);
      const fromAcct = getOwn(cur.accounts, al.fromAccount);
      if (!toAcct || !fromAcct) return { ok: false, code: 'accounts:account_not_found' };
      if (toAcct.id === fromAcct.id) return { ok: false, code: 'accounts:self_transfer_forbidden' };
      if (fromAcct.currency !== toAcct.currency) return { ok: false, code: 'accounts:currency_mismatch' };
      if (!Number.isSafeInteger(fromAcct.balance - amount) || !Number.isSafeInteger(toAcct.balance + amount)) {
        return { ok: false, code: 'accounts:balance_overflow' };
      }
      cur.accounts[fromAcct.id] = { ...fromAcct, balance: fromAcct.balance - amount };
      cur.accounts[toAcct.id] = { ...toAcct, balance: toAcct.balance + amount };
      cur.allowances[al.allowanceId] = { ...al, remaining: al.remaining - amount };
      cur.entries = cur.entries.concat([{
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: typeof input.memo === 'string' ? input.memo : ('allowance:' + al.allowanceId),
        postings: [{ account: fromAcct.id, delta: -amount }, { account: toAcct.id, delta: amount }],
      }]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'accounts.allowance_spent', payload: { allowanceId: al.allowanceId, amount, remaining: al.remaining - amount } }] };
    }

    if (action === 'reclaimAllowance') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const al = getOwn(cur.allowances, input.allowanceId);
      if (!al || al.status !== 'active') return { ok: false, code: 'accounts:allowance_not_active' };
      cur.allowances[al.allowanceId] = { ...al, status: 'reclaimed', remaining: 0 };
      return { ok: true, state: cur, events: [{ topic: 'accounts.allowance_reclaimed', payload: { allowanceId: al.allowanceId } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const cur = normalizeState(state);
    const q = input && typeof input === 'object' ? input : {};
    const atMs = Number.isSafeInteger(q.atMs) ? q.atMs : 0;
    const kind = q.query || 'balances';
    if (kind === 'account' && typeof q.id === 'string') {
      const a = getOwn(cur.accounts, q.id);
      if (!a) return null;
      return { ...a, available: availableBalance(cur, a.id, atMs) };
    }
    if (kind === 'holds') return { holds: Object.values(cur.holds) };
    if (kind === 'allowances') {
      const list = Object.values(cur.allowances);
      return { allowances: typeof q.grantee === 'string' ? list.filter(a => a.grantee === q.grantee) : list };
    }
    if (kind === 'entries') return { entries: cur.entries };
    const balances = byId();
    for (const id of Object.keys(cur.accounts).sort()) {
      const a = getOwn(cur.accounts, id);
      balances[id] = { currency: a.currency, balance: a.balance, available: availableBalance(cur, id, atMs) };
    }
    return { balances };
  },

  describe() {
    const optInt = { anyOf: [{ type: 'integer' }, { type: 'null' }] };
    const postingItem = { type: 'object', properties: { account: { type: 'string' }, delta: { type: 'integer' } }, required: ['account', 'delta'] };
    return {
      commands: [
        { name: 'createAccount', description: 'Create an account.', input: { type: 'object', properties: { id: { type: 'string' }, currency: { type: 'string' }, allowNegative: { type: 'boolean' }, owner: { type: 'string' } }, required: ['id'] } },
        { name: 'post', description: 'Submit balanced double-entry postings.', input: { type: 'object', properties: { postings: { type: 'array', items: postingItem }, memo: { type: 'string' } }, required: ['postings'] } },
        { name: 'hold', description: 'Reserve funds in an expiring hold/escrow.', input: { type: 'object', properties: { holdId: { type: 'string' }, from: { type: 'string' }, to: { type: 'string' }, amount: { type: 'integer' }, expiresAtMs: optInt }, required: ['from', 'to', 'amount'] } },
        { name: 'captureHold', description: 'Settle an active hold.', input: { type: 'object', properties: { holdId: { type: 'string' }, amount: { type: 'integer' } }, required: ['holdId'] } },
        { name: 'releaseHold', description: 'Release an active hold.', input: { type: 'object', properties: { holdId: { type: 'string' } }, required: ['holdId'] } },
        { name: 'grantAllowance', description: 'Reserve an offline Escrow CRDT spending allowance for a peer or agent.', input: { type: 'object', properties: { allowanceId: { type: 'string' }, fromAccount: { type: 'string' }, grantee: { type: 'string' }, amount: { type: 'integer' }, expiresAtMs: optInt }, required: ['fromAccount', 'grantee', 'amount'] } },
        { name: 'spendFromAllowance', description: 'Spend offline from a granted allowance without global consensus.', input: { type: 'object', properties: { allowanceId: { type: 'string' }, toAccount: { type: 'string' }, amount: { type: 'integer' }, memo: { type: 'string' } }, required: ['allowanceId', 'toAccount', 'amount'] } },
        { name: 'reclaimAllowance', description: 'Reclaim unused funds from an allowance.', input: { type: 'object', properties: { allowanceId: { type: 'string' } }, required: ['allowanceId'] } },
      ],
      queries: [
        { name: 'account', description: 'Read one account and its available balance.', input: { type: 'object', properties: { id: { type: 'string' }, atMs: { type: 'integer' } }, required: ['id'] } },
        { name: 'balances', description: 'Read posted and available balances.', input: { type: 'object', properties: { atMs: { type: 'integer' } } } },
        { name: 'allowances', description: 'List active offline spending allowances.', input: { type: 'object', properties: { grantee: { type: 'string' } } } },
        { name: 'holds', description: 'List holds and escrows.', input: { type: 'object', properties: {} } },
        { name: 'entries', description: 'Read the posted entries.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

export const doubleEntryAccounts = componentProgram(doubleEntryAccountsComponent);
