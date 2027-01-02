import { canonicalJson, sha256 } from 'chronolog:crypto';
import {
  MAX_OPEN_EACH, MAX_RUNS_EACH, MAX_UNCLAIMED, claimRefusal, declineRefusal, endsAfter, makesRoom, missingRefusal, requestRefusal, roomFor, showRefusal, standing, stateOf,
} from '../../../../../derivations/src/execution-rules.ts';
import { KEY_ID } from './key-id.mjs';

/**
 * Runs that somebody else makes, in the state of `chronolog/builders` (docs/DERIVATIONS.md "Runs that somebody else makes"). What is decided stands in
 * `execution-rules.ts`; this reads and writes the rows around it.
 *
 * `executors[key id]`: `{ key, maxFuel, atMs, opId }`. `requests[request id]`: `{ request, asker, deadlineMs, askedAtMs, opId, openings, phase }`, with `code` if
 * it was refused and `claim` if it was claimed. The claim lies among the others, with `mode`, `output`, `untilMs` and `asked` besides.
 */
const REQUEST_FORMAT = 'chronolog-run-request/v1';
const REF = /^cas:sha256-[0-9a-f]{64}$/;
/** 32 bytes for the result and 8 for the units. */
const SAID = /^[0-9a-f]{80}$/;
/** What checkers say of an output that can't be had. Who claimed it would agree with them and have delivered nothing. */
const UNDELIVERED = 'f'.repeat(80);
/** 1,184 bytes in base64, in their one spelling. */
const KEM_KEY = /^[A-Za-z0-9+/]{1578}[AEIMQUYcgkosw048]=$/;
const REFUSALS = ['unreadable', 'other_run', 'incomplete', 'too_much', 'terms', 'busy'];
const MAX_EXECUTORS = 256;
const MINUTE = 60_000;
const DAY = 24 * 3600 * 1000;
export const WINDOW_MS = { least: MINUTE, usual: DAY, most: 30 * DAY };

const no = code => ({ ok: false, code });
const own = (of, key) => typeof key === 'string' && Object.prototype.hasOwnProperty.call(of, key);
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const isRef = v => typeof v === 'string' && REF.test(v);
const isCount = v => Number.isSafeInteger(v) && v >= 1;
const exactly = (v, names) => isObject(v) && Object.keys(v).length === names.length && names.every(name => own(v, name));

export const isSaid = v => typeof v === 'string' && SAID.test(v);
/** The units in what was said. Above 2^53 it is rounded, and still more than any request allows. */
const unitsIn = said => parseInt(said.slice(64, 72), 16) * 2 ** 32 + parseInt(said.slice(72), 16);

/** `v` as a request, or null. Nothing but the named fields, so one request has one id. */
function readRequest(v) {
  if (!exactly(v, ['format', 'run', 'work', 'sealed', 'maxFuel', 'runs']) || !exactly(v.runs, ['mode', 'executor'])) return null;
  const { format, run, work, sealed, maxFuel, runs: { mode, executor } } = v;
  if (format !== REQUEST_FORMAT || typeof run !== 'string' || !KEY_ID.test(run) || !isRef(work) || typeof sealed !== 'boolean' || !isCount(maxFuel)) return null;
  return mode === 'trusted' && typeof executor === 'string' && KEY_ID.test(executor) ? { format, run, work, sealed, maxFuel, runs: { mode, executor } } : null;
}
const requestIdOf = ({ format, ...rest }) => sha256(`${format}\0${canonicalJson(rest)}`);

const trusted = (cur, id) => !own(cur.distrusted, id);
const isOpen = (row, ctx) => row.phase === 'open' && ctx.before(row.deadlineMs);
const termsOf = ({ phase, request: { maxFuel, runs: { mode, executor } } }) => ({ phase, executor, mode, maxFuel });
/** A verdict that was taken back for a fault of the checkers' program says nothing of the claim. */
const DISPUTES = { open: 'open', 'claim-upheld': 'upheld', 'claim-refuted': 'refuted', 'both-refuted': 'refuted', faulted: 'none' };
const disputeOf = (cur, claim) => (own(cur.challenges, claim) ? DISPUTES[cur.challenges[claim].status] : 'none');

/** Without the claim, and without the request that it was for. */
function without(cur, claimId) {
  const claims = { ...cur.claims }, requests = { ...cur.requests };
  delete requests[claims[claimId].drvRef];
  delete claims[claimId];
  return { ...cur, claims, requests };
}

/** The author runs things for others under this key, or no longer does (`key: null`). */
export function serve(cur, input, tx) {
  if (!trusted(cur, tx.author)) return no('signer_distrusted');
  const { key, maxFuel } = input, executors = { ...cur.executors };
  if (key === null) delete executors[tx.author];
  else {
    if (typeof key !== 'string' || !KEM_KEY.test(key) || !isCount(maxFuel)) return no('invalid_executor');
    if (!own(executors, tx.author)) {
      const gone = Object.keys(executors).sort().find(id => !trusted(cur, id));
      const room = roomFor(Object.keys(executors).length, MAX_EXECUTORS, gone !== undefined);
      if (room === 'full') return no('executor_limit');
      if (room === 'instead' && gone !== undefined) delete executors[gone];
    }
    executors[tx.author] = { key, maxFuel, atMs: tx.authorTimestampMs, opId: tx.opId };
  }
  return { ok: true, state: { ...cur, executors }, events: [{ topic: '$builders.served', payload: { executor: tx.author, maxFuel: key === null ? null : maxFuel } }] };
}

/** The author asks a named executor for a run. */
export function request(cur, input, tx, ctx) {
  if (!trusted(cur, tx.author)) return no('signer_distrusted');
  const asked = readRequest(input.request), { deadlineMs } = input;
  if (asked === null || !isCount(deadlineMs)) return no('invalid_request');
  const id = requestIdOf(asked), { executor } = asked.runs, offer = own(cur.executors, executor) ? cur.executors[executor] : null;
  const others = Object.entries(cur.requests).filter(([other, row]) => other !== id && row.phase !== 'claimed');
  // Times are asked about only where a limit is reached: what a command goes by ties it to them
  const mine = others.filter(([, row]) => row.phase === 'open' && row.asker === tx.author);
  const openOfAsker = mine.length < MAX_OPEN_EACH ? mine.length : mine.filter(([, row]) => isOpen(row, ctx)).length;
  const ended = others.length < MAX_UNCLAIMED ? [] : others.filter(([, row]) => !isOpen(row, ctx)).sort(([a, x], [b, y]) => x.askedAtMs - y.askedAtMs || (a < b ? -1 : 1));
  const room = roomFor(others.length, MAX_UNCLAIMED, ended.length > 0);
  const before = own(cur.requests, id) ? cur.requests[id] : null;
  const refused = requestRefusal({
    served: offer !== null, trusted: trusted(cur, executor), offeredFuel: offer?.maxFuel ?? 0, maxFuel: asked.maxFuel, spanMs: deadlineMs - tx.authorTimestampMs,
    was: before === null ? 'none' : standing(before.phase, before.phase === 'open' && isOpen(before, ctx)), openOfAsker, openInAll: room === 'full' ? MAX_UNCLAIMED : 0,
  }, ctx.before(deadlineMs));
  if (refused !== null) return no(refused);
  const requests = { ...cur.requests, [id]: { request: asked, asker: tx.author, deadlineMs, askedAtMs: tx.authorTimestampMs, opId: tx.opId, openings: {}, phase: 'open' } };
  if (room === 'instead') delete requests[ended[0][0]];
  return { ok: true, state: { ...cur, requests }, events: [{ topic: '$builders.requested', payload: { request: id, asker: tx.author, executor, deadlineMs } }] };
}

/** The executor says what the run gave, and what content that is. `claimIdOf` names a claim as it does for the other kinds. */
export function claimRun(cur, input, tx, ctx, claimIdOf) {
  const { kind, drvRef, outputRef, runtime, mode, output } = input;
  if (typeof drvRef !== 'string' || !KEY_ID.test(drvRef) || !isSaid(outputRef) || outputRef === UNDELIVERED || typeof mode !== 'string' || !isRef(output)) return no('invalid_claim');
  if (!own(cur.requests, drvRef)) return no('request_not_found');
  const row = cur.requests[drvRef], said = { signer: tx.author, kind, drvRef, outputRef, runtime }, id = claimIdOf(said);
  // The same once more changes nothing
  if (row.claim === id && own(cur.claims, id) && cur.claims[id].output === output) return { ok: true, state: cur };
  const refused = claimRefusal(termsOf(row), { by: tx.author, mode, units: unitsIn(outputRef) }, ctx.before(row.deadlineMs));
  if (refused !== null) return no(refused);
  const mine = Object.entries(cur.claims).filter(([, c]) => c.kind === 'execution' && c.signer === tx.author).sort(([a, x], [b, y]) => x.atMs - y.atMs || (a < b ? -1 : 1));
  const goes = mine.length < MAX_RUNS_EACH ? undefined : mine.find(([old, c]) => makesRoom(ctx.before(c.untilMs), disputeOf(cur, old)));
  const room = roomFor(mine.length, MAX_RUNS_EACH, goes !== undefined);
  if (room === 'full') return no('claim_limit');
  const next = room === 'instead' && goes !== undefined ? without(cur, goes[0]) : cur;
  // Not before any other claim here, so that dating it back doesn't shorten the time there is to look at it
  const atMs = Object.values(cur.claims).reduce((at, c) => Math.max(at, c.atMs), tx.authorTimestampMs), untilMs = ctx.deadline(endsAfter(0, atMs, cur.executionWindowMs));
  return {
    ok: true,
    state: {
      ...next, claims: { ...next.claims, [id]: { ...said, atMs, opId: tx.opId, mode, output, untilMs, asked: 'no' } },
      requests: { ...next.requests, [drvRef]: { ...row, phase: 'claimed', claim: id } },
    },
    events: [{ topic: '$builders.claimed', payload: { claim: id, ...said, mode, output } }],
  };
}

/** The executor won't do it, and says why. */
export function refuse(cur, input, tx, ctx) {
  const { request: id, code } = input;
  if (!own(cur.requests, id)) return no('request_not_found');
  const row = cur.requests[id], refused = declineRefusal(termsOf(row), tx.author, ctx.before(row.deadlineMs));
  if (refused !== null) return no(refused);
  if (!REFUSALS.includes(code)) return no('invalid_refusal');
  return { ok: true, state: { ...cur, requests: { ...cur.requests, [id]: { ...row, phase: 'refused', code } } }, events: [{ topic: '$builders.refused', payload: { request: id, code } }] };
}

/** One of the two who can read a sealed request shows it to checkers. */
export function open(cur, input, tx) {
  const { request: id, opening } = input;
  if (!own(cur.requests, id)) return no('request_not_found');
  const row = cur.requests[id], party = tx.author === row.asker ? 'asker' : tx.author === row.request.runs.executor ? 'executor' : null;
  if (party === null) return no('not_a_party');
  if (!row.request.sealed || !isRef(opening)) return no('invalid_opening');
  return { ok: true, state: { ...cur, requests: { ...cur.requests, [id]: { ...row, openings: { ...row.openings, [party]: opening } } } }, events: [{ topic: '$builders.opened', payload: { request: id, by: party, opening } }] };
}

/** The claim of a request with new fields and a new end of its time. */
function asks(cur, row, more, tx, ctx) {
  const c = cur.claims[row.claim], untilMs = ctx.deadline(endsAfter(c.untilMs, tx.authorTimestampMs, cur.executionWindowMs));
  return { state: { ...cur, claims: { ...cur.claims, [row.claim]: { ...c, ...more, untilMs } } }, untilMs };
}

/** The asker can't get the output that was claimed, or can't open it. */
export function missing(cur, input, tx, ctx) {
  const { request: id } = input;
  if (!own(cur.requests, id)) return no('request_not_found');
  const row = cur.requests[id], c = row.phase === 'claimed' ? cur.claims[row.claim] : null;
  const refused = missingRefusal(row.phase, tx.author === row.asker, c === null ? 'no' : c.asked, c !== null && ctx.before(c.untilMs));
  if (refused !== null) return no(refused);
  const { state, untilMs } = asks(cur, row, { asked: 'open' }, tx, ctx);
  return { ok: true, state, events: [{ topic: '$builders.missing', payload: { request: id, claim: row.claim, untilMs } }] };
}

/** The executor shows it: the entry declares the content again. */
export function show(cur, input, tx, ctx) {
  const { request: id, output } = input;
  if (!own(cur.requests, id)) return no('request_not_found');
  const row = cur.requests[id], c = row.phase === 'claimed' ? cur.claims[row.claim] : null;
  const refused = showRefusal(tx.author === row.request.runs.executor, c === null ? 'no' : c.asked, c !== null && ctx.before(c.untilMs));
  if (refused !== null) return no(refused);
  if (!isRef(output)) return no('invalid_output');
  const { state, untilMs } = asks(cur, row, { asked: 'answered', output }, tx, ctx);
  return { ok: true, state, events: [{ topic: '$builders.shown', payload: { request: id, claim: row.claim, output, untilMs } }] };
}

/** History drops a settled challenge: a claim that was refuted goes with it, or it would look as if nobody had said anything. */
export function forgetDispute(cur, id) {
  return own(cur.claims, id) && cur.claims[id].kind === 'execution' && disputeOf(cur, id) === 'refuted' ? without(cur, id) : cur;
}

/** What ends by itself. Nothing writes it, so a question about it brings the time up to which the domain is final. */
const TIMED = ['late', 'withheld', 'accepted'];
function stateAt(cur, row, atMs) {
  const before = t => atMs === undefined || atMs < t, c = row.phase === 'claimed' ? cur.claims[row.claim] : null;
  return stateOf({
    phase: row.phase, asked: c === null ? 'no' : c.asked, dispute: c === null ? 'none' : disputeOf(cur, row.claim), trusted: trusted(cur, row.request.runs.executor),
  }, before(row.deadlineMs), c === null || before(c.untilMs));
}

/** One request with its state and its claim. */
export function requestAt(cur, { id, atMs }) {
  if (!own(cur.requests, id)) return null;
  const row = cur.requests[id];
  return { id, ...row, state: stateAt(cur, row, atMs), ...(row.phase === 'claimed' ? { said: cur.claims[row.claim] } : {}) };
}

/** The requests in a state, or all. Null: that state can't be told without `atMs`. */
export function requestsAt(cur, { state, atMs }) {
  if (atMs === undefined && TIMED.includes(state)) return null;
  return Object.keys(cur.requests).sort().map(id => {
    const row = cur.requests[id];
    return { id, state: stateAt(cur, row, atMs), asker: row.asker, executor: row.request.runs.executor, deadlineMs: row.deadlineMs, ...(row.claim === undefined ? {} : { claim: row.claim }) };
  }).filter(row => state === undefined || row.state === state);
}

/** What `describe()` says of these commands. */
export function described(object) {
  const id = { type: 'string', pattern: '^[0-9a-f]{64}$' }, ref = { type: 'string', pattern: REF.source }, count = { type: 'integer', minimum: 1 };
  return [
    { name: 'serve', description: 'Run things for others, as they ask: your ML-KEM-768 key for their inputs, and the most fuel for a run. A key of null ends it.',
      input: object({ key: { anyOf: [{ type: 'string', pattern: KEM_KEY.source }, { type: 'null' }] }, maxFuel: count }, ['key']) },
    { name: 'request', description: 'Ask a named executor for a run, up to a deadline.',
      input: object({
        request: object({ format: { type: 'string', enum: [REQUEST_FORMAT] }, run: id, work: ref, sealed: { type: 'boolean' }, maxFuel: count,
          runs: object({ mode: { type: 'string', enum: ['trusted'] }, executor: id }, ['mode', 'executor']) }, ['format', 'run', 'work', 'sealed', 'maxFuel', 'runs']),
        deadlineMs: count,
      }, ['request', 'deadlineMs']) },
    { name: 'refuse', description: 'As the executor, say why you won\'t do a run.', input: object({ request: id, code: { type: 'string', enum: REFUSALS } }, ['request', 'code']) },
    { name: 'open', description: 'Show a sealed request to checkers. They then read its input and its output.', input: object({ request: id, opening: ref }, ['request', 'opening']) },
    { name: 'missing', description: 'As the asker, say that the claimed output can\'t be had or opened. The executor has to show it in time.', input: object({ request: id }, ['request']) },
    { name: 'show', description: 'As the executor, show an output that the asker couldn\'t get.', input: object({ request: id, output: ref }, ['request', 'output']) },
  ];
}
