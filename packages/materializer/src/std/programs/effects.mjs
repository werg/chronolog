import { withDb as withDbRoot } from './shared/sqlite-db.mjs';
const withDb = (state, run) => withDbRoot(state?.dbRoot, run);
import { defineReducer } from 'chronolog/reducer';
import { holds, needWord } from './shared/holds.mjs';
import { normalizeEffectProgram, normalizeEffectIntention, effectPayloadDigest } from '../../../../protocol/src/effect-values.ts';

/** @type {import('chronolog/reducer').InputSchema} */
const hash = { type: 'string', pattern: '^[0-9a-f]{64}$' };
/** @type {import('chronolog/reducer').InputSchema} */
const effectInput = { type: 'object', additionalProperties: false, properties: { effectId: hash }, required: ['effectId'] };
function readRelease(db, effectId) {
  if (!db.query("SELECT name FROM sqlite_master WHERE name='effect_releases'").rows.length) return null;
  const row = db.query('SELECT record FROM effect_releases WHERE effect_id = ?', [effectId]).rows[0];
  return row ? JSON.parse(row[0]) : null;
}
export const effects = defineReducer({
  initialState: {},
  commands: {
    release: {
      description: 'Record one reviewed effect intention for release after common source settlement.',
      input: { type: 'object', additionalProperties: false, properties: {
        effectId: hash, payloadDigest: hash, destination: { type: 'string', minLength: 1, maxLength: 256 },
      }, required: ['effectId', 'payloadDigest', 'destination'] },
      run(state, input, tx, ctx) {
        /** @type {any} */
        const config = normalizeEffectProgram(ctx.config);
        if (!holds(ctx, tx, config.word, {}, config.guests === true)) {
          needWord(ctx, config.word);
          ctx.reject('effect_word_required', config.word);
        }
        if (tx.logId !== ctx.logId) ctx.reject('effect_original_required');
        if (!config.destinations.includes(input.destination)) ctx.reject('effect_destination_denied');
        return withDb(state, db => {
          const previous = readRelease(db, input.effectId);
          if (previous) {
            if (previous.destination !== input.destination || previous.payloadDigest !== input.payloadDigest)
              ctx.reject('effect_release_conflict');
            return { state };
          }
          const raw = ctx.query(config.source.topic, { query: config.source.query, arguments: { effectId: input.effectId } });
          if (raw === null) ctx.reject('effect_intention_missing');
          const intention = normalizeEffectIntention(raw);
          if (intention.id !== input.effectId || effectPayloadDigest(intention.payload) !== input.payloadDigest)
            ctx.reject('effect_payload_mismatch');
          const record = { format: 'chronolog-effect-release/v1', owner: { logId: ctx.logId, owner: 'application' },
            effectId: intention.id, topic: intention.topic, destination: input.destination,
            payload: intention.payload, payloadDigest: input.payloadDigest, releaseOpId: tx.opId };
          db.exec('CREATE TABLE IF NOT EXISTS effect_releases (effect_id TEXT PRIMARY KEY, record TEXT NOT NULL)');
          db.exec('INSERT INTO effect_releases VALUES (?, ?)', [input.effectId, JSON.stringify(record)]);
          return { state: { dbRoot: db.commit() } };
        });
      },
    },
  },
  queries: {
    release: {
      description: 'Read an immutable effect decision; irreversible delivery additionally requires source settlement.',
      input: effectInput,
      run(state, input) { return withDb(state, db => readRelease(db, input.effectId)); },
    },
    releases: {
      description: 'Effect decisions in the order they were recorded, after sequence number `after`: a delivery cursor that needs no history.',
      input: { type: 'object', additionalProperties: false, properties: {
        after: { type: 'integer', minimum: 0 }, limit: { type: 'integer', minimum: 1, maximum: 256 },
      }, required: ['after', 'limit'] },
      run(state, input) {
        return withDb(state, db => {
          if (!db.query("SELECT name FROM sqlite_master WHERE name='effect_releases'").rows.length) return { records: [], next: input.after };
          const rows = db.query('SELECT rowid, record FROM effect_releases WHERE rowid > ? ORDER BY rowid LIMIT ?', [input.after, input.limit]).rows;
          return { records: rows.map(row => JSON.parse(row[1])), next: rows.length ? rows[rows.length - 1][0] : input.after };
        });
      },
    },
  },
});
export default effects;
