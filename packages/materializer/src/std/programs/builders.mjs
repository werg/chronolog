import { canonicalJson, sha256 } from 'chronolog:crypto';
import { decide, fewest, readDecidingRule } from '../../../../authority/src/deciding.ts';
import { LEAST_VOICES, settles, voteRefusal } from '../../../../derivations/src/execution-rules.ts';
import { KEY_ID, idList } from './shared/key-id.mjs';
import { adminWord, withAdminWord } from './shared/holds.mjs';
import { WINDOW_MS, claimRun, described, forgetDispute, isSaid, missing, open, refuse, request, requestAt, requestsAt, serve, show } from './shared/execution.mjs';

/**
 * `chronolog/builders`: derivation governance for a log (`$builders`).
 *
 * - Policy: `builders`, `auditors`, `verifiers`, `threshold`, `requireAudit`,
 *   `requireVerifiable: { publications }`, `verdict` (how many verifiers have to agree, as
 *   `authority/src/deciding.ts` reads a rule, and under `kinds` another one for claims of a kind; never fewer than two),
 *   `sanctions: { onRefuted, onFalseChallenge }` (`'distrust' | 'revoke-role'`),
 *   `maxOpenChallenges` (per challenger), `executionWindowMs`. Whoever may `bind` changes it (`configure`; `addBuilder` / `removeBuilder` with an
 *   `id`). Everybody is named by the id of their key.
 * - Who claims, challenges, votes and reopens writes here as a member. The config can let guests do it too (`guests: true`).
 * - `claim` is its author's word that a derivation has an output. Nothing is signed besides the command. One that is wrong can be
 *   challenged for as long as it stands: its author can't take it back, and only their claims of over 30 days ago make room for new ones.
 * - Whoever re-derived a claim and got another output posts `challenge`. Eligible verifiers (builders, auditors,
 *   verifiers, whoever may `bind`; never the claim's author or the challenger; never a distrusted one) re-derive
 *   outside consensus, and each says with `vote` what they got. The first output that enough of them agree on
 *   resolves the challenge (`basis: 'claimed'`: it is their word, and nobody has proved it): every party whose output differs is sanctioned (the claim's author, a false
 *   challenger, a dissenting verifier). No single key, whatever its rights, can resolve a challenge alone.
 * - Somebody else's run: a member offers to run things (`serve`), another asks them (`request`), and they answer with a claim of kind `execution` or
 *   with `refuse`. `open`, `missing` and `show` are about its sealed input and its output. All of it is in `shared/execution.mjs`.
 * - `distrusted` signers are ignored for every later claim on the log, by this module (builds,
 *   publications, challenges, votes) and by clients (snapshots, checkpoints, claims).
 *
 * A config can name another word in place of `bind`, wherever this says it: `policy: { word }`.
 */

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const DERIVATION_KINDS = ['build', 'publication'];
const CLAIM_KINDS = [...DERIVATION_KINDS, 'execution'];
const SANCTIONS = ['distrust', 'revoke-role'];
const MAX_RESOLVED = 256;
const MAX_VOTES = 64;
const MAX_CLAIMS_EACH = 256;
const CLAIM_STANDS_MS = 30 * 24 * 3600 * 1000;
const MAX_DISTRUSTED = 4096;
const MAX_ROUNDS = 8;
const MAX_FAULTS = 256;
const MAX_SANCTION_LOG = 512;

/** Why a guest can't take part, or null. */
const barred = (ctx, tx) => (tx.guest !== undefined && ctx.config?.guests !== true ? { ok: false, code: 'guests' } : null);

const own = (of, key) => typeof key === 'string' && Object.prototype.hasOwnProperty.call(of, key);
const isRuntime = v => typeof v === 'string' && v.length > 0 && v.length <= 256;
/** What a derivation gave: a content, or of an execution the 40 bytes of its result and units. */
const isOutput = (kind, v) => (kind === 'execution' ? isSaid(v) : typeof v === 'string' && CAS_REF.test(v));

const isWindow = v => Number.isSafeInteger(v) && v >= WINDOW_MS.least && v <= WINDOW_MS.most;

/** What `author` says, by a name of its own: the same words of two people are two claims. */
const claimIdOf = ({ signer, kind, drvRef, outputRef, runtime }) => sha256('chronolog/claim/v2:' + canonicalJson([signer, kind, drvRef, outputRef, runtime]));

function claim(cur, input, tx, ctx) {
  if (isDistrusted(cur, tx.author)) return { ok: false, code: 'signer_distrusted' };
  const { kind, drvRef, outputRef, runtime } = input;
  if (!isRuntime(runtime)) return { ok: false, code: 'invalid_claim' };
  if (kind === 'execution') return claimRun(cur, input, tx, ctx, claimIdOf);
  if (!DERIVATION_KINDS.includes(kind) || typeof drvRef !== 'string' || !CAS_REF.test(drvRef) || !isOutput(kind, outputRef)) return { ok: false, code: 'invalid_claim' };
  const said = { signer: tx.author, kind, drvRef, outputRef, runtime };
  const id = claimIdOf(said);
  if (own(cur.claims, id)) return { ok: true, state: cur };
  // Not before any other claim here: who dates one back can't have it make room the sooner
  const atMs = Object.values(cur.claims).reduce((at, c) => Math.max(at, c.atMs), tx.authorTimestampMs);
  const claims = { ...cur.claims, [id]: { ...said, atMs, opId: tx.opId } };
  const mine = Object.keys(claims).filter(k => claims[k].signer === tx.author && claims[k].kind !== 'execution');
  if (mine.length > MAX_CLAIMS_EACH) {
    const oldest = mine.sort((a, b) => claims[a].atMs - claims[b].atMs || (a < b ? -1 : 1))[0];
    if (atMs - claims[oldest].atMs < CLAIM_STANDS_MS) return { ok: false, code: 'claim_limit' };
    delete claims[oldest];
  }
  return { ok: true, state: { ...cur, claims }, events: [{ topic: '$builders.claimed', payload: { claim: id, ...said } }] };
}

/**
 * How many verifiers settle a dispute, in the only form it has, or null: `{ need }`, and under `kinds` the same for claims of a kind. Each rule by itself
 * asks for two or more. No `voteMs`: nothing here counts by itself once a time is over.
 */
function readVerdict(v) {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return null;
  const { kinds, ...usual } = v, listed = kinds === undefined ? {} : kinds;
  if (listed === null || typeof listed !== 'object' || Array.isArray(listed)) return null;
  const rules = [usual, ...Object.values(listed)].map(readDecidingRule);
  if (!Object.keys(listed).every(kind => CLAIM_KINDS.includes(kind))) return null;
  if (!rules.every(rule => rule !== null && rule.voteMs === undefined && (typeof rule.need !== 'number' || (rule.need >= LEAST_VOICES && rule.need <= MAX_VOTES)))) return null;
  const names = Object.keys(listed);
  return { ...rules[0], ...(names.length === 0 ? {} : { kinds: Object.fromEntries(names.map((kind, i) => [kind, rules[i + 1]])) }) };
}
/** Who is named to verify, each once. Whoever may `bind` can vote too, and is in no list. */
const listedIn = cfg => [...new Set([...cfg.builders, ...cfg.auditors, ...cfg.verifiers])];
/** Whether each rule takes at least two of so many, and no more than can vote. */
const enoughIn = (verdict, listed) => [verdict, ...Object.values(verdict.kinds ?? {})].every(rule => {
  const few = fewest(rule, Math.max(listed, LEAST_VOICES));
  return few >= LEAST_VOICES && few <= MAX_VOTES;
});

function normalize(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const rv = s.requireVerifiable && typeof s.requireVerifiable === 'object' ? s.requireVerifiable : {};
  const sanctions = s.sanctions && typeof s.sanctions === 'object' ? s.sanctions : {};
  return {
    builders: idList(s.builders),
    auditors: idList(s.auditors),
    verifiers: idList(s.verifiers),
    threshold: typeof s.threshold === 'number' && s.threshold >= 1 ? Math.floor(s.threshold) : 1,
    requireAudit: Boolean(s.requireAudit),
    requireVerifiable: { publications: rv.publications === true },
    verdict: readVerdict(s.verdict) ?? { need: LEAST_VOICES },
    sanctions: {
      onRefuted: SANCTIONS.includes(sanctions.onRefuted) ? sanctions.onRefuted : 'distrust',
      onFalseChallenge: SANCTIONS.includes(sanctions.onFalseChallenge) ? sanctions.onFalseChallenge : 'distrust',
    },
    maxOpenChallenges: Number.isSafeInteger(s.maxOpenChallenges) && s.maxOpenChallenges >= 1 ? s.maxOpenChallenges : 8,
    executionWindowMs: isWindow(s.executionWindowMs) ? s.executionWindowMs : WINDOW_MS.usual,
    executors: s.executors && typeof s.executors === 'object' && !Array.isArray(s.executors) ? s.executors : {},
    requests: s.requests && typeof s.requests === 'object' && !Array.isArray(s.requests) ? s.requests : {},
    claims: s.claims && typeof s.claims === 'object' && !Array.isArray(s.claims) ? s.claims : {},
    challenges: s.challenges && typeof s.challenges === 'object' && !Array.isArray(s.challenges) ? s.challenges : {},
    distrusted: s.distrusted && typeof s.distrusted === 'object' && !Array.isArray(s.distrusted) ? s.distrusted : {},
    faults: s.faults && typeof s.faults === 'object' && !Array.isArray(s.faults) ? s.faults : {},
    sanctionLog: Array.isArray(s.sanctionLog) ? s.sanctionLog : [],
  };
}

function isDistrusted(cfg, pk) {
  return Object.prototype.hasOwnProperty.call(cfg.distrusted, pk);
}

function eligibleVerifier(cfg, ctx, pk) {
  if (isDistrusted(cfg, pk)) return false;
  return cfg.builders.includes(pk) || cfg.auditors.includes(pk) || cfg.verifiers.includes(pk) || ctx.can(adminWord(ctx.config), { who: pk });
}

function configure(cur, input) {
  const next = { ...cur };
  if (Array.isArray(input.builders)) next.builders = idList(input.builders);
  if (Array.isArray(input.auditors)) next.auditors = idList(input.auditors);
  if (Array.isArray(input.verifiers)) next.verifiers = idList(input.verifiers);
  if (typeof input.threshold === 'number' && Number.isInteger(input.threshold) && input.threshold >= 1) next.threshold = input.threshold;
  if (typeof input.requireAudit === 'boolean') next.requireAudit = input.requireAudit;
  if (input.requireVerifiable !== undefined) {
    const rv = input.requireVerifiable;
    if (!rv || typeof rv !== 'object' || Array.isArray(rv)) return null;
    next.requireVerifiable = { publications: typeof rv.publications === 'boolean' ? rv.publications : cur.requireVerifiable.publications };
  }
  if (input.verdict !== undefined) {
    // Never fewer than two independent verifiers: no single key resolves a challenge
    const verdict = readVerdict(input.verdict);
    if (verdict === null || !enoughIn(verdict, listedIn(next).length)) return null;
    next.verdict = verdict;
  }
  if (input.executionWindowMs !== undefined) {
    if (!isWindow(input.executionWindowMs)) return null;
    next.executionWindowMs = input.executionWindowMs;
  }
  if (input.sanctions !== undefined) {
    const s = input.sanctions;
    if (!s || typeof s !== 'object' || Array.isArray(s)) return null;
    if (s.onRefuted !== undefined && !SANCTIONS.includes(s.onRefuted)) return null;
    if (s.onFalseChallenge !== undefined && !SANCTIONS.includes(s.onFalseChallenge)) return null;
    next.sanctions = { onRefuted: s.onRefuted || cur.sanctions.onRefuted, onFalseChallenge: s.onFalseChallenge || cur.sanctions.onFalseChallenge };
  }
  if (input.maxOpenChallenges !== undefined) {
    if (!Number.isSafeInteger(input.maxOpenChallenges) || input.maxOpenChallenges < 1 || input.maxOpenChallenges > 256) return null;
    next.maxOpenChallenges = input.maxOpenChallenges;
  }
  return next;
}

function logSanction(next, entry) {
  next.sanctionLog = next.sanctionLog.concat([entry]).slice(-MAX_SANCTION_LOG);
}

/**
 * Sanction pk for challenge (reversible: the entry records every challenge that sanctions pk and
 * the roles it lost, so lifting the last one restores them).
 */
function sanction(next, events, pk, reason, challenge, tx) {
  const prev = isDistrusted(next, pk) ? next.distrusted[pk] : null;
  if (prev !== null && prev.by.includes(challenge.id)) return;
  if (prev === null && Object.keys(next.distrusted).length >= MAX_DISTRUSTED) return;
  const mode = reason === 'false-challenge' ? next.sanctions.onFalseChallenge : next.sanctions.onRefuted;
  const revokedRoles = prev !== null ? prev.revokedRoles.slice() : [];
  if (mode === 'revoke-role') {
    for (const role of ['builders', 'auditors', 'verifiers']) {
      if (next[role].includes(pk)) { next[role] = next[role].filter(k => k !== pk); if (!revokedRoles.includes(role)) revokedRoles.push(role); }
    }
  }
  next.distrusted = { ...next.distrusted, [pk]: {
    reason, challenge: challenge.id, kind: challenge.kind, atMs: tx.authorTimestampMs, opId: tx.opId,
    by: (prev !== null ? prev.by : []).concat([challenge.id]).sort(), revokedRoles: revokedRoles.sort(),
  } };
  logSanction(next, { action: 'sanction', signer: pk, reason, challenge: challenge.id, atMs: tx.authorTimestampMs, opId: tx.opId });
  events.push({ topic: '$builders.sanctioned', payload: { signer: pk, reason, challenge: challenge.id, kind: challenge.kind, revokedRole: revokedRoles.length > 0 } });
}

/** Lift the sanction challenge id placed on pk; the last lifted one restores pk and its roles. */
function lift(next, events, pk, id, why, tx) {
  if (!isDistrusted(next, pk)) return;
  const prev = next.distrusted[pk];
  if (!prev.by.includes(id)) return;
  const by = prev.by.filter(k => k !== id);
  const distrusted = { ...next.distrusted };
  if (by.length > 0) distrusted[pk] = { ...prev, by };
  else {
    delete distrusted[pk];
    for (const role of prev.revokedRoles) next[role] = idList(next[role].concat([pk]));
  }
  next.distrusted = distrusted;
  logSanction(next, { action: 'lift', signer: pk, why, challenge: id, atMs: tx.authorTimestampMs, opId: tx.opId });
  events.push({ topic: '$builders.lifted', payload: { signer: pk, challenge: id, why, cleared: by.length === 0 } });
}

/** Lift every sanction the settled verdict of challenge c applied. */
function liftVerdict(next, events, c, why, tx) {
  for (const s of (Array.isArray(c.sanctioned) ? c.sanctioned : [])) lift(next, events, s.signer, c.id, why, tx);
}

/** Resolve a challenge once enough agree on one output; sanction every party that disagrees. */
function tryResolve(next, events, id, tx) {
  const c = next.challenges[id];
  const rule = next.verdict.kinds?.[c.kind] ?? next.verdict;
  const people = listedIn(next).filter(id => id !== c.signer && id !== c.challenger && !isDistrusted(next, id)).length;
  const resolved = [...new Set(Object.values(c.votes))].sort().find(out => {
    const voices = new Map();
    for (const [voter, says] of Object.entries(c.votes)) if (says === out) voices.set(voter, 'yes');
    return settles(decide(rule, { people, openedMs: c.openedAtMs, nowMs: tx.authorTimestampMs, voices }) === 'passed', voices.size);
  });
  if (resolved === undefined) return;
  // A reopened verdict: lift what the previous round sanctioned before applying this round's.
  const previous = Array.isArray(c.rounds) && c.rounds.length > 0 ? c.rounds[c.rounds.length - 1] : null;
  if (previous !== null) liftVerdict(next, events, { id, sanctioned: previous.sanctioned }, 'reopened', tx);
  const sanctioned = [];
  if (c.claimedOutput !== resolved) sanctioned.push({ signer: c.signer, reason: 'refuted-claim' });
  if (c.recomputedOutput !== resolved) sanctioned.push({ signer: c.challenger, reason: 'false-challenge' });
  // Every voter of every round whose output differs from the settled one (a voter's latest vote counts).
  const ballots = {};
  for (const r of (Array.isArray(c.rounds) ? c.rounds : [])) Object.assign(ballots, r.votes);
  Object.assign(ballots, c.votes);
  for (const [voter, out] of Object.entries(ballots).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
    if (out !== resolved && voter !== c.signer && voter !== c.challenger) sanctioned.push({ signer: voter, reason: 'refuted-claim' });
  }
  const done = {
    ...c, status: resolved === c.claimedOutput ? 'claim-upheld' : resolved === c.recomputedOutput ? 'claim-refuted' : 'both-refuted',
    resolvedOutput: resolved, resolvedAtMs: tx.authorTimestampMs, basis: 'claimed', sanctioned,
  };
  next.challenges = { ...next.challenges, [id]: done };
  for (const s of sanctioned) sanction(next, events, s.signer, s.reason, done, tx);
  events.push({ topic: '$builders.resolved', payload: { challenge: id, status: done.status, output: resolved, basis: done.basis } });
  // Bound retained history: drop the oldest resolved challenges.
  const evictableIds = Object.keys(next.challenges).filter(k => next.challenges[k].status !== 'open').sort((a, b) => next.challenges[a].resolvedAtMs - next.challenges[b].resolvedAtMs || (a < b ? -1 : 1));
  if (evictableIds.length > MAX_RESOLVED) {
    const keep = { ...next.challenges };
    for (const k of evictableIds.slice(0, evictableIds.length - MAX_RESOLVED)) {
      const { claims, requests } = forgetDispute(next, k);
      Object.assign(next, { claims, requests });
      delete keep[k];
    }
    next.challenges = keep;
  }
}

/** Its author derived a claim again and got something else. */
function challenge(cur, input, tx) {
  if (isDistrusted(cur, tx.author)) return { ok: false, code: 'challenger_distrusted' };
  const id = input.claim;
  if (!own(cur.claims, id)) return { ok: false, code: 'claim_not_found' };
  const said = cur.claims[id];
  if (!isOutput(said.kind, input.recomputedOutput) || input.recomputedOutput === said.outputRef) {
    return { ok: false, code: 'invalid_recomputed_output' };
  }
  if (said.signer === tx.author) return { ok: false, code: 'self_challenge' };
  if (own(cur.challenges, id)) return { ok: false, code: 'challenge_exists' };
  const open = Object.values(cur.challenges).filter(c => c.status === 'open' && c.challenger === tx.author).length;
  if (open >= cur.maxOpenChallenges) return { ok: false, code: 'challenge_limit' };
  const entry = {
    id, kind: said.kind, drvRef: said.drvRef, signer: said.signer, challenger: tx.author,
    claimedOutput: said.outputRef, recomputedOutput: input.recomputedOutput,
    status: 'open', openedAtMs: tx.authorTimestampMs, opId: tx.opId, votes: {}, runtimes: [], evidence: [], rounds: [],
  };
  const next = { ...cur, challenges: { ...cur.challenges, [id]: entry } };
  return {
    ok: true, state: next,
    events: [{ topic: '$builders.challenged', payload: { challenge: id, kind: entry.kind, signer: entry.signer, challenger: tx.author, drvRef: entry.drvRef } }],
  };
}

/** Why `tx.author` can't say what the derivation of `c` gives, or null. */
function cannotVote(cur, c, input, tx, ctx) {
  if (!isOutput(c.kind, input.outputRef) || !isRuntime(input.runtime)) return { ok: false, code: 'invalid_vote' };
  const party = tx.author === c.signer || tx.author === c.challenger, code = voteRefusal(party, !party && eligibleVerifier(cur, ctx, tx.author));
  return code === null ? null : { ok: false, code };
}

/** What a verifier got who derived it again. Each votes once in a round. */
function vote(cur, input, tx, ctx) {
  const id = input.challenge;
  if (!own(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status !== 'open') return { ok: false, code: 'challenge_resolved' };
  const no = cannotVote(cur, c, input, tx, ctx);
  if (no !== null) return no;
  if (own(c.votes, tx.author)) return { ok: false, code: 'voted_already' };
  if (Object.keys(c.votes).length >= MAX_VOTES) return { ok: false, code: 'vote_limit' };
  const votes = { ...c.votes, [tx.author]: input.outputRef };
  const runtimes = [...new Set([...(Array.isArray(c.runtimes) ? c.runtimes : []), input.runtime])].sort();
  const next = { ...cur, challenges: { ...cur.challenges, [id]: { ...c, votes, runtimes } } };
  const events = [{ topic: '$builders.voted', payload: { challenge: id, votes: Object.keys(votes).length } }];
  tryResolve(next, events, id, tx);
  return { ok: true, state: next, events };
}

/**
 * Reopen a settled (or faulted) verdict with something new: the vote of a verifier who has not voted
 * on it before or with a runtime not used before, or evidence not cited before. An identical
 * re-challenge is rejected. The new round needs enough voices of its own; when it
 * settles, the previous round's sanctions are lifted and the new ones applied.
 */
function reopen(cur, input, tx, ctx) {
  const id = input.challenge;
  if (!own(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status === 'open') return { ok: false, code: 'challenge_open' };
  const rounds = Array.isArray(c.rounds) ? c.rounds : [];
  if (rounds.length >= MAX_ROUNDS) return { ok: false, code: 'reopen_limit' };
  if (input.evidence !== undefined && (typeof input.evidence !== 'string' || !CAS_REF.test(input.evidence))) return { ok: false, code: 'invalid_evidence' };
  const seenSigners = new Set(Object.keys(c.votes));
  const seenRuntimes = new Set(Array.isArray(c.runtimes) ? c.runtimes : []);
  for (const r of rounds) { for (const k of Object.keys(r.votes)) seenSigners.add(k); for (const rt of r.runtimes) seenRuntimes.add(rt); }
  const seenEvidence = new Set(Array.isArray(c.evidence) ? c.evidence : []);
  const votes = {};
  const runtimes = [];
  let fresh = input.evidence !== undefined && !seenEvidence.has(input.evidence);
  if (input.outputRef !== undefined) {
    const no = cannotVote(cur, c, input, tx, ctx);
    if (no !== null) return no;
    votes[tx.author] = input.outputRef;
    runtimes.push(input.runtime);
    if (!seenSigners.has(tx.author) || !seenRuntimes.has(input.runtime)) fresh = true;
  }
  if (!fresh) return { ok: false, code: 'reopen_not_new' };
  const round = { votes: c.votes, runtimes: Array.isArray(c.runtimes) ? c.runtimes : [], status: c.status, resolvedOutput: c.resolvedOutput === undefined ? null : c.resolvedOutput, sanctioned: Array.isArray(c.sanctioned) ? c.sanctioned : [], closedAtMs: tx.authorTimestampMs };
  const reopened = {
    ...c, status: 'open', votes, runtimes, rounds: rounds.concat([round]),
    evidence: input.evidence === undefined ? (Array.isArray(c.evidence) ? c.evidence : []) : (Array.isArray(c.evidence) ? c.evidence : []).concat([input.evidence]),
    sanctioned: [], reopenedAtMs: tx.authorTimestampMs,
  };
  delete reopened.resolvedOutput;
  delete reopened.basis;
  delete reopened.fault;
  const next = { ...cur, challenges: { ...cur.challenges, [id]: reopened } };
  const events = [{ topic: '$builders.reopened', payload: { challenge: id, round: rounds.length + 1, by: tx.author } }];
  tryResolve(next, events, id, tx);
  return { ok: true, state: next, events };
}

/**
 * Fault, not fraud: whoever may `bind` declares that settled verdicts were caused by a known bug in
 * `fn` (a reducer, replay function, bundler or verifier, by hash). Everyone those verdicts
 * sanctioned is pardoned, no one is sanctioned instead, and `faults[fn]` flags every derivation
 * using it for re-verification under the fixed version.
 */
function fault(cur, input, tx) {
  if (typeof input.fn !== 'string' || !CAS_REF.test(input.fn)) return { ok: false, code: 'invalid_fault_fn' };
  const ids = Array.isArray(input.challenges) ? input.challenges : [];
  if (ids.length > 256) return { ok: false, code: 'invalid_fault_challenges' };
  if (input.notes !== undefined && (typeof input.notes !== 'string' || input.notes.length > 1024)) return { ok: false, code: 'invalid_fault_notes' };
  if (Object.keys(cur.faults).length >= MAX_FAULTS && !Object.prototype.hasOwnProperty.call(cur.faults, input.fn)) return { ok: false, code: 'fault_limit' };
  const next = { ...cur, challenges: { ...cur.challenges } };
  const events = [];
  for (const id of ids) {
    if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(next.challenges, id)) return { ok: false, code: 'challenge_not_found' };
    const c = next.challenges[id];
    if (c.status === 'open') return { ok: false, code: 'challenge_open' };
    if (c.status === 'faulted') continue;
    liftVerdict(next, events, c, 'fault', tx);
    const prevRounds = Array.isArray(c.rounds) ? c.rounds : [];
    const archivedRound = {
      votes: c.votes, runtimes: Array.isArray(c.runtimes) ? c.runtimes : [], status: c.status,
      resolvedOutput: c.resolvedOutput === undefined ? null : c.resolvedOutput,
      sanctioned: Array.isArray(c.sanctioned) ? c.sanctioned : [], closedAtMs: tx.authorTimestampMs,
    };
    next.challenges[id] = {
      ...c, status: 'faulted', fault: input.fn, faultedAtMs: tx.authorTimestampMs,
      sanctioned: [], rounds: prevRounds.concat([archivedRound]),
    };
  }
  const prior = Object.prototype.hasOwnProperty.call(cur.faults, input.fn) ? cur.faults[input.fn].challenges : [];
  next.faults = { ...cur.faults, [input.fn]: {
    atMs: tx.authorTimestampMs, opId: tx.opId, by: tx.author,
    challenges: Array.from(new Set(prior.concat(ids))).sort(), ...(input.notes === undefined ? {} : { notes: input.notes }),
  } };
  events.push({ topic: '$builders.faulted', payload: { fn: input.fn, challenges: ids.length } });
  return { ok: true, state: next, events };
}

export const attestedBuilders = {
  reduce(state, tx, ctx) {
    const cur = normalize(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_builders_input' };
    if (adminWord(ctx.config) === null) return { ok: false, code: 'invalid_builders_policy' };
    // No action is the default one: the log asks for `bind` by the name that the write gives
    const action = input.action ?? tx.intent;
    if (action === 'claim') return barred(ctx, tx) ?? claim(cur, input, tx, ctx);
    if (action === 'challenge') return barred(ctx, tx) ?? challenge(cur, input, tx);
    if (action === 'vote') return barred(ctx, tx) ?? vote(cur, input, tx, ctx);
    if (action === 'reopen') return barred(ctx, tx) ?? reopen(cur, input, tx, ctx);
    if (action === 'serve') return barred(ctx, tx) ?? serve(cur, input, tx);
    if (action === 'request') return barred(ctx, tx) ?? request(cur, input, tx, ctx);
    if (action === 'refuse') return barred(ctx, tx) ?? refuse(cur, input, tx, ctx);
    if (action === 'open') return barred(ctx, tx) ?? open(cur, input, tx);
    if (action === 'missing') return barred(ctx, tx) ?? missing(cur, input, tx, ctx);
    if (action === 'show') return barred(ctx, tx) ?? show(cur, input, tx, ctx);
    if (action === 'fault') return fault(cur, input, tx);
    if (action === 'pardon') {
      if (typeof input.signer !== 'string' || !isDistrusted(cur, input.signer)) return { ok: false, code: 'not_distrusted' };
      const next = { ...cur };
      const entry = cur.distrusted[input.signer];
      const distrusted = { ...cur.distrusted };
      delete distrusted[input.signer];
      next.distrusted = distrusted;
      for (const role of Array.isArray(entry.revokedRoles) ? entry.revokedRoles : []) next[role] = idList(next[role].concat([input.signer]));
      logSanction(next, { action: 'pardon', signer: input.signer, by: tx.author, atMs: tx.authorTimestampMs, opId: tx.opId });
      return { ok: true, state: next, events: [{ topic: '$builders.pardoned', payload: { signer: input.signer } }] };
    }
    if (action === 'addBuilder' || action === 'removeBuilder') {
      if (typeof input.id !== 'string' || !KEY_ID.test(input.id)) return { ok: false, code: 'invalid_builder_id' };
      const builders = action === 'addBuilder'
        ? idList(cur.builders.concat([input.id]))
        : cur.builders.filter(k => k !== input.id);
      return { ok: true, state: { ...cur, builders }, events: [{ topic: '$builders.updated', payload: { threshold: cur.threshold, verdict: cur.verdict } }] };
    }
    if (action !== 'configure') return { ok: false, code: 'unknown_builders_action' };
    const next = configure(cur, input);
    if (next === null) return { ok: false, code: 'invalid_builders_input' };
    return { ok: true, state: next, events: [{ topic: '$builders.updated', payload: { threshold: next.threshold, verdict: next.verdict } }] };
  },
  query(state, input) {
    const cur = normalize(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'distrusted') {
        if (typeof input.signer === 'string') return isDistrusted(cur, input.signer);
        return Object.keys(cur.distrusted).sort();
      }
      if (input.kind === 'claim') return own(cur.claims, input.id) ? cur.claims[input.id] : null;
      if (input.kind === 'challenge') return own(cur.challenges, input.id) ? cur.challenges[input.id] : null;
      if (input.kind === 'faults') return cur.faults;
      if (input.kind === 'executors') return Object.fromEntries(Object.entries(cur.executors).filter(([id]) => !isDistrusted(cur, id)));
      if (input.kind === 'request') return requestAt(cur, input);
      if (input.kind === 'requests') return requestsAt(cur, input);
      if (input.kind === 'openChallenges') {
        return Object.keys(cur.challenges).filter(k => cur.challenges[k].status === 'open').sort();
      }
    }
    return cur;
  },
  describe(_state, ctx) {
    const text = { type: 'string' }, ids = { type: 'array', items: { type: 'string', pattern: '^[0-9a-f]{64}$' } };
    const ref = { type: 'string', pattern: '^cas:sha256-[0-9a-f]{64}$' };
    const object = (properties, required = []) => ({ type: 'object', properties, required });
    const sanction = { type: 'string', enum: SANCTIONS }, id = { type: 'string', pattern: '^[0-9a-f]{64}$' };
    const output = { anyOf: [ref, { type: 'string', pattern: '^[0-9a-f]{80}$' }] }, part = { type: 'integer', minimum: 1 };
    const need = { anyOf: [{ type: 'integer', minimum: LEAST_VOICES, maximum: MAX_VOTES }, { type: 'array', items: part, minItems: 2, maxItems: 2 }] };
    const rule = object({ need }, ['need']);
    return withAdminWord({
      commands: [
        { name: 'configure', needs: 'bind', description: 'Say who builds, audits and verifies, and what a verdict takes and brings.',
          input: object({ builders: ids, auditors: ids, verifiers: ids, threshold: { type: 'integer', minimum: 1 }, requireAudit: { type: 'boolean' },
            requireVerifiable: object({ publications: { type: 'boolean' } }), verdict: object({ need, kinds: object(Object.fromEntries(CLAIM_KINDS.map(kind => [kind, rule]))) }, ['need']),
            executionWindowMs: { type: 'integer', minimum: WINDOW_MS.least, maximum: WINDOW_MS.most },
            sanctions: object({ onRefuted: sanction, onFalseChallenge: sanction }), maxOpenChallenges: { type: 'integer', minimum: 1, maximum: 256 } }) },
        { name: 'addBuilder', needs: 'bind', description: 'Name one more builder.', input: object({ id: text }, ['id']) },
        { name: 'removeBuilder', needs: 'bind', description: 'Take a builder off the list.', input: object({ id: text }, ['id']) },
        { name: 'claim', description: 'Say that a derivation has an output, or as its executor what a requested run gave (`mode` and the content `output` go with that).',
          input: object({ kind: { type: 'string', enum: CLAIM_KINDS }, drvRef: { anyOf: [ref, id] }, outputRef: output, runtime: text, mode: text, output: ref }, ['kind', 'drvRef', 'outputRef', 'runtime']) },
        ...described(object),
        { name: 'challenge', description: 'Say that a claim is wrong: you derived it again and got something else.', input: object({ claim: text, recomputedOutput: output }, ['claim', 'recomputedOutput']) },
        { name: 'vote', description: 'As a verifier, say what the disputed derivation gave you.', input: object({ challenge: text, outputRef: output, runtime: text }, ['challenge', 'outputRef', 'runtime']) },
        { name: 'reopen', description: 'Open a settled verdict again with something new.', input: object({ challenge: text, outputRef: output, runtime: text, evidence: ref }, ['challenge']) },
        { name: 'fault', needs: 'bind', description: 'Say that verdicts came of a known bug, and pardon whom they hit.',
          input: object({ fn: ref, challenges: { type: 'array', items: text }, notes: text }, ['fn']) },
        { name: 'pardon', needs: 'bind', description: 'Trust somebody again.', input: object({ signer: text }, ['signer']) },
      ],
      queries: [],
    }, ctx);
  },
};
