import { sha256, canonicalJson, applicationEffectId } from 'chronolog:crypto';
import { withDb } from './shared/sqlite-db.mjs';
import { get as casGet } from 'chronolog:cas';
import { defineReducer } from 'chronolog/reducer';
import { admission as authorityAdmission } from 'chronolog/authority';
import { normalizeOutboxBatch, normalizeOutboxPolicy, outboxAuthority, outboxGrantMatches } from '../../../../protocol/src/outbox-model.ts';
import { MESSAGE_PREFIX, MAX_MESSAGE_BYTES } from 'chronolog/outbox-values';

const HASH = /^[0-9a-f]{64}$/;
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const hashSchema = { type: 'string', pattern: '^[0-9a-f]{64}$' };
const indexSchema = { type: 'integer', minimum: 0, maximum: 255 };
const batchSchema = {
  type: 'object', additionalProperties: false,
  properties: {
    format: { type: 'string', enum: ['chronolog-outbox-batch/v1'] }, target: hashSchema,
    channel: { type: 'string', pattern: '^[a-z][a-z0-9_-]{0,63}$' }, generation: hashSchema,
    wrapKey: { type: 'string', pattern: '^[0-9a-f]{2368}$' }, recipient: hashSchema,
    recipientEpoch: { type: 'integer', minimum: 0 }, nonce: hashSchema,
    count: { type: 'integer', minimum: 1, maximum: 256 },
    encapsulation: { type: 'string', pattern: '^[0-9a-f]{2176}$' },
    root: { type: 'string', pattern: '^cas:sha256-[0-9a-f]{64}$' },
  },
  required: ['format', 'target', 'channel', 'generation', 'wrapKey', 'recipient', 'recipientEpoch', 'nonce', 'count', 'encapsulation', 'root'],
};

function utf8(text) {
  const out = [];
  for (const char of text) {
    const n = char.codePointAt(0);
    if (n < 128) out.push(n);
    else if (n < 2048) out.push(192 | (n >> 6), 128 | (n & 63));
    else if (n < 65536) out.push(224 | (n >> 12), 128 | ((n >> 6) & 63), 128 | (n & 63));
    else out.push(240 | (n >> 18), 128 | ((n >> 12) & 63), 128 | ((n >> 6) & 63), 128 | (n & 63));
  }
  return out;
}
const dbWith = (state, run) => withDb(state?.dbRoot, run);

/** Exactly the same pinned authorization is used by global admission and sender execution. */
function authorizeSend(ctx, author, raw) {
  let policy, batch;
  try { policy = normalizeOutboxPolicy(ctx.config?.policy); batch = normalizeOutboxBatch(raw); }
  catch { return { ok: false, code: 'outbox:invalid' }; }
  if (!policy.channels.includes(batch.channel)) return { ok: false, code: 'outbox:channel_denied' };
  const authority = outboxAuthority(policy, ctx.logId);
  const observed = policy.authority === 'self'
    ? { status: 'verified', result: { present: true, value: ctx.query('$authority', { query: 'grant', arguments: { generation: batch.generation } }) } }
    : ctx.observe(authority, { kind: 'authority', query: { kind: 'grant', generation: batch.generation } });
  if (observed?.status !== 'verified' || observed.result?.present !== true
      || !outboxGrantMatches(observed.result.value, ctx.logId, author, batch, authority))
    return { ok: false, code: 'outbox:authority_unavailable' };
  return { ok: true };
}

function queryMessage(state, input) {
  return dbWith(state, db => {
    if (!db.query("SELECT name FROM sqlite_master WHERE name='outbox_requests'").rows.length) return null;
    const row = db.query('SELECT record FROM outbox_requests WHERE request_key = ?', [input.requestKey]).rows[0];
    if (!row) return null;
    const record = JSON.parse(row[0]);
    if (input.index >= record.batch.count) return null;
    return { ...record, index: input.index, effectId: applicationEffectId(record.request, 'outbox/' + input.index) };
  });
}

export const sender = defineReducer({
  initialState: {},
  commands: {
    send: {
      description: 'Commit one encrypted message batch under an authorized grant and stable request identity.',
      input: batchSchema,
      run(state, batch, tx, ctx) {
        if (tx.logId !== ctx.logId || tx.visibility !== 'public' || tx.importedFrom || tx.historyInclusion
            || tx.updates.length !== 1 || tx.updates[0].topic !== '$outbox')
          ctx.reject('outbox:invalid');
        const allowed = authorizeSend(ctx, tx.author, batch);
        if (!allowed.ok) return allowed;
        if (!HASH.test(tx.requestKey || '') || !HASH.test(tx.intent || '') || !tx.request)
          ctx.reject('outbox:request_context_required');
        const record = { requestKey: tx.requestKey, request: tx.request, intent: tx.intent,
          operation: tx.opId, author: tx.author, batch };
        return dbWith(state, db => {
          db.exec('CREATE TABLE IF NOT EXISTS outbox_requests (request_key TEXT PRIMARY KEY, record TEXT NOT NULL)');
          db.exec('INSERT INTO outbox_requests VALUES (?, ?)', [tx.requestKey, canonicalJson(record)]);
          const events = Array.from({ length: batch.count }, (_, index) => {
            const slot = 'outbox/' + index;
            return { topic: 'outbox/message', slot, payload: { id: ctx.effectId(slot), index,
              target: batch.target, channel: batch.channel } };
          });
          return { ok: true, state: { dbRoot: db.commit() }, events };
        });
      },
    },
  },
  queries: {
    authorize: {
      description: 'Check the pinned sender policy and verified grant for one candidate batch.',
      input: { type: 'object', properties: { author: { type: 'string', pattern: '^[0-9a-f]{3904}$' }, batch: batchSchema }, required: ['author', 'batch'], additionalProperties: false },
      run(_state, input, ctx) { return authorizeSend(ctx, input.author, input.batch); },
    },
    message: {
      description: 'Read one committed message effect by canonical request key and batch index.',
      input: { type: 'object', properties: { requestKey: hashSchema, index: indexSchema }, required: ['requestKey', 'index'], additionalProperties: false },
      run: queryMessage,
    },
  },
});

/** A sealed, explicit admission composition; non-sender traffic keeps the selected base policy. */
export function withOutboxAdmission(base) {
  return {
    ...base,
    authorize(state, tx, ctx) {
      if (tx.updates?.length === 1 && tx.updates[0].topic === '$outbox') {
        const envelope = tx.updates[0].input;
        if (tx.visibility !== 'public' || tx.logId !== ctx.logId || tx.importedFrom || tx.historyInclusion
            || !envelope || Object.keys(envelope).length !== 2 || envelope.command !== 'send'
            || !own(envelope, 'arguments')) return { ok: false, code: 'outbox:invalid' };
        const bindingPolicy = ctx.topic('$reducers')?.topics?.$outbox?.config?.policy;
        if (canonicalJson(ctx.config?.outbox ?? null) !== canonicalJson(bindingPolicy ?? null))
          return { ok: false, code: 'outbox:policy_mismatch' };
        return ctx.query('$outbox', { query: 'authorize', arguments: { author: tx.author, batch: envelope.arguments } });
      }
      return base.authorize(state, tx, ctx);
    },
  };
}
export const admission = withOutboxAdmission(authorityAdmission);

const HEX_BYTES = /^(?:[0-9a-f]{2})+$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;

/** The committed leaf at `index` of `batch`'s content tree, or null when the content is malformed. */
function readCommittedLeaf(batch, index) {
  const read = ref => {
    // A malformed link is malformed content; a well-formed but absent one is a missing dependency.
    if (typeof ref !== 'string' || !(HASH.test(ref) || CAS_REF.test(ref))) return null;
    const text = casGet(ref);
    try {
      const outer = JSON.parse(text);
      if (typeof outer?.bytesHex !== 'string' || outer.bytesHex.length > 264192 || !HEX_BYTES.test(outer.bytesHex)) return null;
      return JSON.parse(outer.bytesHex.match(/../g).map(byte => String.fromCharCode(parseInt(byte, 16))).join(''));
    } catch {
      return null;
    }
  };
  if (!Number.isSafeInteger(batch?.count) || batch.count < 1) return null;
  let ref = batch.root;
  for (let depth = Math.ceil(Math.log2(batch.count)) - 1; depth >= 0; depth--) {
    const node = read(ref);
    if (node?.format !== 'chronolog-outbox-node/v1' || Object.keys(node).length !== 3) return null;
    ref = (index >> depth) & 1 ? node.right : node.left;
  }
  const node = read(ref);
  if (node?.format !== 'chronolog-outbox-leaf/v1' || node.index !== index || !HASH.test(node.leaf?.commitment || '')) return null;
  return node.leaf;
}

/** The content-opening wrapper certifies the exact source query and stable effect, never a new acceptance rule. */
export function verifyMessage(ctx, input) {
  if (!input || !HASH.test(input.source || '') || !HASH.test(input.requestKey || '')
      || !HASH.test(input.salt || '') || !Number.isInteger(input.index) || input.index < 0 || input.index >= 256 || input.value === undefined)
    return { ok: false, code: 'message_input_invalid' };
  let claim;
  if (input.source === ctx.logId) {
    const record = ctx.query('$outbox', { query: 'message', arguments: { requestKey: input.requestKey, index: input.index } });
    // Same-owner delivery reads the committed sender and its content-addressed leaf directly.
    if (!record)
      return { ok: false, code: 'message_authority_unavailable' };
    const leaf = readCommittedLeaf(record.batch, input.index);
    if (leaf === null) return { ok: false, code: 'outbox:content_invalid' };
    claim = { ...record, commitment: leaf.commitment };
  } else {
    const observed = ctx.observe(input.source, { kind: 'outbox-message', requestKey: input.requestKey, index: input.index });
    if (observed?.status !== 'verified' || observed.result?.present !== true || !observed.result.value)
      return { ok: false, code: 'message_authority_unavailable' };
    claim = observed.result.value;
  }
  const batch = claim.batch;
  if (batch?.target !== ctx.logId || claim.index !== input.index || claim.requestKey !== input.requestKey)
    return { ok: false, code: 'message_target_mismatch' };
  const expected = applicationEffectId(claim.request, 'outbox/' + input.index);
  if (claim.effectId !== expected || claim.request.logId !== input.source || claim.request.partition !== 'public')
    return { ok: false, code: 'message_identity_mismatch' };
  const bytes = utf8(canonicalJson(input.value));
  if (bytes.length > MAX_MESSAGE_BYTES) return { ok: false, code: 'message_size_limit' };
  const salt = input.salt.match(/../g).map(h => parseInt(h, 16));
  if (sha256(new Uint8Array([...MESSAGE_PREFIX, ...salt, ...bytes])) !== claim.commitment)
    return { ok: false, code: 'message_commitment_mismatch' };
  return { ok: true, id: expected, source: input.source, channel: batch.channel, author: claim.author, value: input.value };
}

export const inboxComponent = {
  reduce(state, tx, ctx) {
    if (!ctx.can('reader')) return { ok: false, code: 'reader_required' };
    const message = verifyMessage(ctx, tx.payload);
    if (!message.ok) return message;
    const allowed = ctx.config?.sources?.[message.source] ?? (message.source === ctx.logId ? ctx.config?.sources?.self : undefined);
    if (!Array.isArray(allowed) || !allowed.includes(message.channel)) return { ok: false, code: 'message_source_denied' };
    return dbWith(state, db => {
      db.exec('CREATE TABLE IF NOT EXISTS inbox_messages (id TEXT PRIMARY KEY, record TEXT NOT NULL)');
      if (db.query('SELECT id FROM inbox_messages WHERE id = ?', [message.id]).rows.length) return { ok: true, state };
      const id = message.id, record = { source: message.source, channel: message.channel, author: message.author, value: message.value };
      db.exec('INSERT INTO inbox_messages VALUES (?, ?)', [id, canonicalJson(record)]);
      return { ok: true, state: { dbRoot: db.commit() } };
    });
  },
  query(state, input) {
    return dbWith(state, db => {
      if (!db.query("SELECT name FROM sqlite_master WHERE name='inbox_messages'").rows.length) return input?.id ? null : {};
      if (input?.id) { const row = db.query('SELECT record FROM inbox_messages WHERE id = ?', [input.id]).rows[0]; return row ? JSON.parse(row[0]) : null; }
      return Object.fromEntries(db.query('SELECT id, record FROM inbox_messages WHERE id > ? ORDER BY id LIMIT ?', [input?.after ?? '', input?.limit ?? 128]).rows.map(([id, record]) => [id, JSON.parse(record)]));
    });
  },
};
const openingSchema = { type: 'object', properties: { source: hashSchema, requestKey: hashSchema, index: indexSchema,
  salt: hashSchema, value: true },
  required: ['source', 'requestKey', 'index', 'salt', 'value'], additionalProperties: false };
export const inbox = defineReducer({
  initialState: {},
  commands: { receive: { description: 'Consume one certified message effect once.', input: openingSchema,
    run(state, input, tx, ctx) { return inboxComponent.reduce(state, { ...tx, payload: input }, ctx); } } },
  queries: {
    messages: { description: 'Read a bounded page of received messages keyed by stable effect ID.',
      input: { type: 'object', properties: { after: hashSchema, limit: { type: 'integer', minimum: 1, maximum: 256 } }, additionalProperties: false },
      run(state, input) { return inboxComponent.query(state, input); } },
    message: { description: 'Read one received message by stable effect ID.', input: { type: 'object', properties: { id: hashSchema }, required: ['id'], additionalProperties: false },
      run(state, input) { return inboxComponent.query(state, input); } },
  },
});
export default inbox;
