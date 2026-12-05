import { DRV_NODE_JS } from './drv-node.js'
import { REDUCERS_STATE_JS } from './reducers-state.js'

/**
 * `chronolog/builders`: derivation governance for a log (`$builders`).
 *
 * - Policy: `builders`, `auditors`, `verifiers`, `threshold`, `requireAudit`,
 *   `requireMountApproval`, `requireVerifiable: { reducers, publications }`, `quorum` (>= 2),
 *   `sanctions: { onRefuted, onFalseChallenge }` (`'distrust' | 'revoke-role'`),
 *   `maxOpenChallenges` (per challenger). Administrators change it (`configure`, the default action, alias `setPolicy`; `addBuilder` /
 *   `removeBuilder` with `publicKey`).
 * - Claims (`chronolog-attestation/v1`) bind a derivation to its output. A writer who re-derived
 *   a claim and got another output posts `challenge`. Eligible verifiers (builders, auditors,
 *   verifiers, administrators; never the claim's signer or the challenger; never a distrusted key)
 *   re-derive outside consensus and their signed claims on the same derivation are relayed with
 *   `attest`. The first output `quorum` distinct verifiers agree on resolves the challenge: every
 *   party whose output differs is sanctioned (the claim's signer, a false challenger, a dissenting
 *   verifier). No single key, administrators included, can resolve a challenge alone.
 * - `distrusted` signers are ignored for every later claim on the log, by this module (builds,
 *   publications, challenges, votes) and by clients (snapshots, checkpoints, claims).
 */
export const STD_BUILDERS_SOURCE = `
import { verifyMLDSA65, canonicalJson, sha256 } from 'chronolog:crypto';
import { get as casGet } from 'chronolog:cas';
${REDUCERS_STATE_JS}
${DRV_NODE_JS}

const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/;
const SIGNATURE_HEX = /^[0-9a-f]{6618}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const CLAIM_FORMAT = 'chronolog-attestation/v1';
const DERIVATION_KINDS = ['build', 'publication', 'state', 'control', 'checkpoint', 'verify'];
const CLAIM_KEYS = ['format', 'kind', 'drvRef', 'outputRef', 'runtime', 'verdict', 'notes', 'context', 'steps'];
const SANCTIONS = ['distrust', 'revoke-role'];
const MAX_RESOLVED = 256;
const MAX_VOTES = 64;
const MAX_DISTRUSTED = 4096;
const MAX_ROUNDS = 8;
const MAX_FAULTS = 256;
const MAX_SANCTION_LOG = 512;
const MAX_TOPIC_POLICIES = 256;
const TOPIC_POLICY_KEYS = ['authorities', 'auditors', 'threshold', 'requireAudit', 'requireMountApproval', 'requireVerifiable', 'allowAdminBypass', 'adminSubmitOnly'];

function isAdmin(ctx, actor) {
  return ctx.can('administrator', actor);
}

function uniqueSortedHex(list) {
  return Array.from(new Set((Array.isArray(list) ? list : []).filter(k => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))).sort();
}

function validPolicyTopicName(topic) {
  return typeof topic === 'string' && topic.length > 0 && topic.length <= 128 &&
    topic !== '__proto__' && topic !== 'constructor' && topic !== 'prototype';
}

function normalizeTopicPolicy(raw, strict) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (strict && Object.keys(raw).some(k => !TOPIC_POLICY_KEYS.includes(k))) return null;
  const out = {};
  if (raw.authorities !== undefined) {
    if (!Array.isArray(raw.authorities) || (strict && raw.authorities.some(k => typeof k !== 'string' || !SIGNING_KEY_HEX.test(k)))) return null;
    out.authorities = uniqueSortedHex(raw.authorities);
  }
  if (raw.auditors !== undefined) {
    if (!Array.isArray(raw.auditors) || (strict && raw.auditors.some(k => typeof k !== 'string' || !SIGNING_KEY_HEX.test(k)))) return null;
    out.auditors = uniqueSortedHex(raw.auditors);
  }
  if (raw.threshold !== undefined) {
    if (typeof raw.threshold !== 'number' || !Number.isSafeInteger(raw.threshold) || raw.threshold < 1) return null;
    out.threshold = raw.threshold;
  }
  if (raw.requireAudit !== undefined) {
    if (typeof raw.requireAudit !== 'boolean') return null;
    out.requireAudit = raw.requireAudit;
  }
  if (raw.requireMountApproval !== undefined) {
    if (raw.requireMountApproval !== null && (typeof raw.requireMountApproval !== 'string' || raw.requireMountApproval.length === 0)) return null;
    out.requireMountApproval = raw.requireMountApproval;
  }
  if (raw.requireVerifiable !== undefined) {
    if (typeof raw.requireVerifiable !== 'boolean') return null;
    out.requireVerifiable = raw.requireVerifiable;
  }
  if (raw.allowAdminBypass !== undefined) {
    if (typeof raw.allowAdminBypass !== 'boolean') return null;
    out.allowAdminBypass = raw.allowAdminBypass;
  }
  if (raw.adminSubmitOnly !== undefined) {
    if (typeof raw.adminSubmitOnly !== 'boolean') return null;
    out.adminSubmitOnly = raw.adminSubmitOnly;
  }
  return out;
}

function normalizeTopicPolicies(raw, strict) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return strict ? null : {};
  const entries = Object.entries(raw);
  if (entries.length > MAX_TOPIC_POLICIES) return strict ? null : {};
  const out = {};
  for (const [topic, policy] of entries) {
    if (!validPolicyTopicName(topic)) {
      if (strict) return null;
      continue;
    }
    const norm = normalizeTopicPolicy(policy, strict);
    if (norm === null) {
      if (strict) return null;
      continue;
    }
    out[topic] = norm;
  }
  return out;
}

function resolveTopicPolicy(cfg, topic) {
  const tp = cfg.topicPolicies;
  if (!tp || typeof tp !== 'object') return null;
  if (Object.prototype.hasOwnProperty.call(tp, topic)) return tp[topic];
  if (Object.prototype.hasOwnProperty.call(tp, '*')) return tp['*'];
  return null;
}

function effectiveTopicPolicy(cfg, topic, policy) {
  return {
    authorities: Array.isArray(policy.authorities) ? policy.authorities : cfg.builders,
    auditors: Array.isArray(policy.auditors) ? policy.auditors : cfg.auditors,
    threshold: typeof policy.threshold === 'number' ? policy.threshold : cfg.threshold,
    requireAudit: typeof policy.requireAudit === 'boolean' ? policy.requireAudit : cfg.requireAudit,
    requireMountApproval: policy.requireMountApproval !== undefined ? policy.requireMountApproval : cfg.requireMountApproval,
    requireVerifiable: typeof policy.requireVerifiable === 'boolean' ? policy.requireVerifiable : cfg.requireVerifiable.reducers,
    allowAdminBypass: policy.allowAdminBypass === true,
    adminSubmitOnly: typeof policy.adminSubmitOnly === 'boolean' ? policy.adminSubmitOnly : topic.startsWith('$'),
  };
}

function claimMessage(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.format !== CLAIM_FORMAT) return null;
  if (Object.keys(p).some(k => !CLAIM_KEYS.includes(k))) return null;
  if (typeof p.outputRef !== 'string' || !CAS_REF.test(p.outputRef)) return null;
  if (p.drvRef !== undefined && (typeof p.drvRef !== 'string' || !CAS_REF.test(p.drvRef))) return null;
  if (p.steps !== undefined && (typeof p.steps !== 'string' || !CAS_REF.test(p.steps) || p.kind === 'audit')) return null;
  if (p.kind === 'audit') {
    if (p.verdict !== 'approved' && p.verdict !== 'revoked') return null;
  } else if (!DERIVATION_KINDS.includes(p.kind) || typeof p.drvRef !== 'string' || typeof p.runtime !== 'string' || p.verdict !== undefined) {
    return null;
  }
  return 'chronolog/attestation/v1:' + canonicalJson(p);
}

/** The claim's message when its signature verifies, else null. */
function verifiedClaim(att) {
  if (!att || typeof att !== 'object') return null;
  if (typeof att.signer !== 'string' || !SIGNING_KEY_HEX.test(att.signer)) return null;
  if (typeof att.signature !== 'string' || !SIGNATURE_HEX.test(att.signature)) return null;
  const msg = claimMessage(att.payload);
  if (msg === null || !verifyMLDSA65(att.signer, msg, att.signature)) return null;
  return msg;
}

function claimIdOf(att, msg) {
  return sha256('chronolog/claim-id/v1:' + att.signer + ':' + msg);
}

function normalize(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const rv = s.requireVerifiable && typeof s.requireVerifiable === 'object' ? s.requireVerifiable : {};
  const sanctions = s.sanctions && typeof s.sanctions === 'object' ? s.sanctions : {};
  const topicPolicies = normalizeTopicPolicies(s.topicPolicies, false);
  return {
    builders: uniqueSortedHex(s.builders),
    auditors: uniqueSortedHex(s.auditors),
    verifiers: uniqueSortedHex(s.verifiers),
    threshold: typeof s.threshold === 'number' && s.threshold >= 1 ? Math.floor(s.threshold) : 1,
    requireAudit: Boolean(s.requireAudit),
    requireMountApproval: typeof s.requireMountApproval === 'string' ? s.requireMountApproval : null,
    requireVerifiable: {
      reducers: rv.reducers === true,
      publications: rv.publications === true,
      ...(rv.verifications === true ? { verifications: true } : {}),
    },
    ...(Object.keys(topicPolicies).length > 0 ? { topicPolicies } : {}),
    quorum: Number.isSafeInteger(s.quorum) && s.quorum >= 2 ? s.quorum : 2,
    sanctions: {
      onRefuted: SANCTIONS.includes(sanctions.onRefuted) ? sanctions.onRefuted : 'distrust',
      onFalseChallenge: SANCTIONS.includes(sanctions.onFalseChallenge) ? sanctions.onFalseChallenge : 'distrust',
    },
    maxOpenChallenges: Number.isSafeInteger(s.maxOpenChallenges) && s.maxOpenChallenges >= 1 ? s.maxOpenChallenges : 8,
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
  return cfg.builders.includes(pk) || cfg.auditors.includes(pk) || cfg.verifiers.includes(pk) || isAdmin(ctx, pk);
}

function configure(cur, input) {
  const next = { ...cur };
  if (Array.isArray(input.builders)) next.builders = uniqueSortedHex(input.builders);
  if (Array.isArray(input.auditors)) next.auditors = uniqueSortedHex(input.auditors);
  if (Array.isArray(input.verifiers)) next.verifiers = uniqueSortedHex(input.verifiers);
  if (typeof input.threshold === 'number' && Number.isInteger(input.threshold) && input.threshold >= 1) next.threshold = input.threshold;
  if (typeof input.requireAudit === 'boolean') next.requireAudit = input.requireAudit;
  if (input.requireMountApproval === null || typeof input.requireMountApproval === 'string') next.requireMountApproval = input.requireMountApproval;
  if (input.requireVerifiable !== undefined) {
    const rv = input.requireVerifiable;
    if (!rv || typeof rv !== 'object' || Array.isArray(rv)) return null;
    const rvNext = {
      reducers: typeof rv.reducers === 'boolean' ? rv.reducers : cur.requireVerifiable.reducers,
      publications: typeof rv.publications === 'boolean' ? rv.publications : cur.requireVerifiable.publications,
      ...((typeof rv.verifications === 'boolean' ? rv.verifications : cur.requireVerifiable.verifications === true) ? { verifications: true } : {}),
    };
    next.requireVerifiable = rvNext;
  }
  if (input.quorum !== undefined) {
    // Never fewer than two independent verifiers: no single key resolves a challenge.
    if (!Number.isSafeInteger(input.quorum) || input.quorum < 2 || input.quorum > MAX_VOTES) return null;
    next.quorum = input.quorum;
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
  if (input.topicPolicies !== undefined) {
    const tp = normalizeTopicPolicies(input.topicPolicies, true);
    if (tp === null) return null;
    if (Object.keys(tp).length > 0) next.topicPolicies = tp;
    else delete next.topicPolicies;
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
    for (const role of prev.revokedRoles) next[role] = uniqueSortedHex(next[role].concat([pk]));
  }
  next.distrusted = distrusted;
  logSanction(next, { action: 'lift', signer: pk, why, challenge: id, atMs: tx.authorTimestampMs, opId: tx.opId });
  events.push({ topic: '$builders.lifted', payload: { signer: pk, challenge: id, why, cleared: by.length === 0 } });
}

/** Lift every sanction the settled verdict of challenge c applied. */
function liftVerdict(next, events, c, why, tx) {
  for (const s of (Array.isArray(c.sanctioned) ? c.sanctioned : [])) lift(next, events, s.signer, c.id, why, tx);
}

/** Resolve a topic binding's module specifier through $reducers.imports when aliased. */
function resolvedBindingModule(reducers, binding) {
  if (!binding || typeof binding.module !== 'string') return null;
  if (reducers && reducers.imports && typeof reducers.imports === 'object' && typeof reducers.imports[binding.module] === 'string') {
    return reducers.imports[binding.module];
  }
  return binding.module;
}

/** Collect active (drvRef, outputRef) pairs referenced by $reducers.topics[*].verifications and build derivations so eviction never drops an active refutation. */
function activeVerificationKeys(ctx) {
  const keys = new Set();
  const reducers = ctx.topic('$reducers');
  if (!reducers || typeof reducers !== 'object' || !reducers.topics || typeof reducers.topics !== 'object') return keys;
  for (const binding of Object.values(reducers.topics)) {
    if (!binding || typeof binding !== 'object') continue;
    const modRef = resolvedBindingModule(reducers, binding);
    if (typeof binding.derivation === 'string' && typeof modRef === 'string') {
      keys.add(binding.derivation + '\\0' + modRef);
    }
    if (!binding.verifications || typeof binding.verifications !== 'object') continue;
    for (const vref of Object.values(binding.verifications)) {
      if (vref && typeof vref === 'object' && typeof vref.drvRef === 'string' && typeof vref.outputRef === 'string') {
        keys.add(vref.drvRef + '\\0' + vref.outputRef);
      }
    }
  }
  return keys;
}

/** Resolve a challenge once one output reaches the quorum; sanction every party that disagrees. */
function tryResolve(next, events, id, tx, ctx) {
  const c = next.challenges[id];
  const tally = {};
  for (const out of Object.values(c.votes)) tally[out] = (tally[out] || 0) + 1;
  const resolved = Object.keys(tally).sort().find(out => tally[out] >= next.quorum);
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
    resolvedOutput: resolved, resolvedAtMs: tx.authorTimestampMs, sanctioned,
  };
  next.challenges = { ...next.challenges, [id]: done };
  for (const s of sanctioned) sanction(next, events, s.signer, s.reason, done, tx);
  events.push({ topic: '$builders.resolved', payload: { challenge: id, status: done.status, output: resolved } });
  // Bound retained history: drop the oldest resolved challenges, NEVER evicting any challenge
  // covering an active verification whose current OR prior round was refuted (a later mutable
  // claim-upheld or unrelated fault must not cause eviction of an earlier pinned-verifier freeze!).
  const pinnedActive = activeVerificationKeys(ctx);
  const evictableIds = Object.keys(next.challenges).filter(k => {
    const ch = next.challenges[k];
    if (ch.status === 'open') return false;
    const hasRefutation = ch.status === 'claim-refuted' || ch.status === 'both-refuted' ||
      (Array.isArray(ch.rounds) && ch.rounds.some(r => r && (r.status === 'claim-refuted' || r.status === 'both-refuted')));
    if (hasRefutation && pinnedActive.has(ch.drvRef + '\\0' + ch.claimedOutput)) return false;
    return true;
  }).sort((a, b) => next.challenges[a].resolvedAtMs - next.challenges[b].resolvedAtMs || (a < b ? -1 : 1));
  if (evictableIds.length > MAX_RESOLVED) {
    const keep = { ...next.challenges };
    for (const k of evictableIds.slice(0, evictableIds.length - MAX_RESOLVED)) delete keep[k];
    next.challenges = keep;
  }
}

function challenge(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  if (isDistrusted(cur, tx.author)) return { ok: false, code: 'challenger_distrusted' };
  if (input.challenger !== undefined && input.challenger !== tx.author) return { ok: false, code: 'challenger_mismatch' };
  const claim = input.claim;
  const msg = verifiedClaim(claim);
  if (msg === null || claim.payload.kind === 'audit') return { ok: false, code: 'invalid_claim' };
  if (input.drvRef !== claim.payload.drvRef || input.claimedOutput !== claim.payload.outputRef) return { ok: false, code: 'challenge_claim_mismatch' };
  if (typeof input.recomputedOutput !== 'string' || !CAS_REF.test(input.recomputedOutput) || input.recomputedOutput === claim.payload.outputRef) {
    return { ok: false, code: 'invalid_recomputed_output' };
  }
  if (claim.signer === tx.author) return { ok: false, code: 'self_challenge' };
  const id = claimIdOf(claim, msg);
  if (Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_exists' };
  const open = Object.values(cur.challenges).filter(c => c.status === 'open' && c.challenger === tx.author).length;
  if (open >= cur.maxOpenChallenges) return { ok: false, code: 'challenge_limit' };
  const entry = {
    id, kind: claim.payload.kind, drvRef: claim.payload.drvRef, signer: claim.signer, challenger: tx.author,
    claimedOutput: claim.payload.outputRef, recomputedOutput: input.recomputedOutput,
    status: 'open', openedAtMs: tx.authorTimestampMs, opId: tx.opId, votes: {}, runtimes: [], evidence: [], rounds: [],
  };
  const next = { ...cur, challenges: { ...cur.challenges, [id]: entry } };
  return {
    ok: true, state: next,
    events: [{ topic: '$builders.challenged', payload: { challenge: id, kind: entry.kind, signer: entry.signer, challenger: tx.author, drvRef: entry.drvRef } }],
  };
}

function attest(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  const id = input.challenge;
  if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status !== 'open') return { ok: false, code: 'challenge_resolved' };
  const claims = Array.isArray(input.claims) ? input.claims : [];
  if (claims.length === 0 || claims.length > MAX_VOTES) return { ok: false, code: 'invalid_claims' };
  const votes = { ...c.votes };
  const runtimes = Array.isArray(c.runtimes) ? c.runtimes.slice() : [];
  let added = 0;
  for (const claim of claims) {
    if (verifiedClaim(claim) === null || claim.payload.kind === 'audit' || claim.payload.drvRef !== c.drvRef) return { ok: false, code: 'invalid_claim' };
    const pk = claim.signer;
    if (pk === c.signer || pk === c.challenger) return { ok: false, code: 'party_cannot_verify' };
    if (!eligibleVerifier(cur, ctx, pk)) return { ok: false, code: 'verifier_not_eligible' };
    if (Object.prototype.hasOwnProperty.call(votes, pk)) continue;
    if (Object.keys(votes).length >= MAX_VOTES) return { ok: false, code: 'vote_limit' };
    votes[pk] = claim.payload.outputRef;
    if (!runtimes.includes(claim.payload.runtime)) runtimes.push(claim.payload.runtime);
    added++;
  }
  if (added === 0) return { ok: false, code: 'no_new_votes' };
  const next = { ...cur, challenges: { ...cur.challenges, [id]: { ...c, votes, runtimes: runtimes.sort() } } };
  const events = [{ topic: '$builders.attested', payload: { challenge: id, votes: Object.keys(votes).length } }];
  tryResolve(next, events, id, tx, ctx);
  return { ok: true, state: next, events };
}

/**
 * Reopen a settled (or faulted) verdict with something new: verifier claims from signers who have
 * not voted on it before, a verifier runtime or version not used before, or evidence not cited
 * before. An identical re-challenge is rejected. The new round needs its own quorum; when it
 * settles, the previous round's sanctions are lifted and the new ones applied.
 */
function reopen(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  const id = input.challenge;
  if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status === 'open') return { ok: false, code: 'challenge_open' };
  const rounds = Array.isArray(c.rounds) ? c.rounds : [];
  if (rounds.length >= MAX_ROUNDS) return { ok: false, code: 'reopen_limit' };
  if (input.evidence !== undefined && (typeof input.evidence !== 'string' || !CAS_REF.test(input.evidence))) return { ok: false, code: 'invalid_evidence' };
  const claims = Array.isArray(input.claims) ? input.claims : [];
  if (claims.length > MAX_VOTES) return { ok: false, code: 'invalid_claims' };
  const seenSigners = new Set(Object.keys(c.votes));
  const seenRuntimes = new Set(Array.isArray(c.runtimes) ? c.runtimes : []);
  for (const r of rounds) { for (const k of Object.keys(r.votes)) seenSigners.add(k); for (const rt of r.runtimes) seenRuntimes.add(rt); }
  const seenEvidence = new Set(Array.isArray(c.evidence) ? c.evidence : []);
  const votes = {};
  const runtimes = [];
  let fresh = input.evidence !== undefined && !seenEvidence.has(input.evidence);
  for (const claim of claims) {
    if (verifiedClaim(claim) === null || claim.payload.kind === 'audit' || claim.payload.drvRef !== c.drvRef) return { ok: false, code: 'invalid_claim' };
    const pk = claim.signer;
    if (pk === c.signer || pk === c.challenger) return { ok: false, code: 'party_cannot_verify' };
    if (!eligibleVerifier(cur, ctx, pk)) return { ok: false, code: 'verifier_not_eligible' };
    if (Object.prototype.hasOwnProperty.call(votes, pk)) continue;
    votes[pk] = claim.payload.outputRef;
    if (!runtimes.includes(claim.payload.runtime)) runtimes.push(claim.payload.runtime);
    if (!seenSigners.has(pk) || !seenRuntimes.has(claim.payload.runtime)) fresh = true;
  }
  if (!fresh) return { ok: false, code: 'reopen_not_new' };
  const round = { votes: c.votes, runtimes: Array.isArray(c.runtimes) ? c.runtimes : [], status: c.status, resolvedOutput: c.resolvedOutput === undefined ? null : c.resolvedOutput, sanctioned: Array.isArray(c.sanctioned) ? c.sanctioned : [], closedAtMs: tx.authorTimestampMs };
  const reopened = {
    ...c, status: 'open', votes, runtimes: runtimes.sort(), rounds: rounds.concat([round]),
    evidence: input.evidence === undefined ? (Array.isArray(c.evidence) ? c.evidence : []) : (Array.isArray(c.evidence) ? c.evidence : []).concat([input.evidence]),
    sanctioned: [], reopenedAtMs: tx.authorTimestampMs,
  };
  delete reopened.resolvedOutput;
  delete reopened.fault;
  const next = { ...cur, challenges: { ...cur.challenges, [id]: reopened } };
  const events = [{ topic: '$builders.reopened', payload: { challenge: id, round: rounds.length + 1, by: tx.author } }];
  tryResolve(next, events, id, tx, ctx);
  return { ok: true, state: next, events };
}

/**
 * Prove a claim wrong (or right) on-log with a one-step proof against its step commitment
 * (\`claim.payload.steps\`). The kernel verifies the step (\`verify: { kind: 'replay-step', proof,
 * derivation }\`) and passes its verdict as \`verified\`; no quorum or deadline is involved.
 * \`step-invalid\` refutes the claim and sanctions its signer; \`step-valid\` upholds it and
 * sanctions the prover (a false challenge); \`proof-invalid\` rejects the op. A settled challenge
 * on the same claim is replaced as a new round (its sanctions lifted); a proven refutation is final
 * except by a known-bug fault declaration.
 */
function prove(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  if (isDistrusted(cur, tx.author)) return { ok: false, code: 'challenger_distrusted' };
  const claim = input.claim;
  const msg = verifiedClaim(claim);
  if (msg === null || claim.payload.kind === 'audit') return { ok: false, code: 'invalid_claim' };
  if (typeof claim.payload.steps !== 'string') return { ok: false, code: 'claim_without_steps' };
  if (claim.signer === tx.author) return { ok: false, code: 'self_challenge' };
  const v = input.verify;
  if (!v || typeof v !== 'object' || v.kind !== 'replay-step' || !v.proof || typeof v.proof !== 'object' || !v.derivation || typeof v.derivation !== 'object') {
    return { ok: false, code: 'invalid_proof' };
  }
  const d = v.derivation;
  if (d.drvRef !== claim.payload.drvRef || d.outputRef !== claim.payload.outputRef || d.runtime !== claim.payload.runtime ||
      Object.keys(d).length !== 3 || v.proof.steps !== claim.payload.steps) {
    return { ok: false, code: 'proof_claim_mismatch' };
  }
  const verdict = input.verified;
  if (!verdict || typeof verdict !== 'object' || (verdict.status !== 'step-invalid' && verdict.status !== 'step-valid')) {
    return verdict && typeof verdict.reason === 'string' ? { ok: false, code: 'proof_invalid', detail: verdict.reason } : { ok: false, code: 'proof_invalid' };
  }
  const id = claimIdOf(claim, msg);
  const prior = Object.prototype.hasOwnProperty.call(cur.challenges, id) ? cur.challenges[id] : null;
  const proofKey = sha256(canonicalJson({ index: v.proof.index, omitted: v.proof.omitted === undefined ? null : v.proof.omitted }));
  if (prior !== null && prior.proof && prior.proof.key === proofKey) return { ok: false, code: 'reopen_not_new' };
  if (prior !== null && prior.status === 'claim-refuted' && prior.proof) return { ok: false, code: 'claim_already_refuted' };
  const refuted = verdict.status === 'step-invalid';
  const next = { ...cur, challenges: { ...cur.challenges } };
  const events = [];
  const rounds = prior === null ? [] : (Array.isArray(prior.rounds) ? prior.rounds : []);
  if (prior !== null && prior.status !== 'open') {
    if (rounds.length >= MAX_ROUNDS) return { ok: false, code: 'reopen_limit' };
    liftVerdict(next, events, prior, 'reopened', tx);
  }
  const sanctioned = refuted ? [{ signer: claim.signer, reason: 'refuted-claim' }] : [{ signer: tx.author, reason: 'false-challenge' }];
  const entry = {
    id, kind: claim.payload.kind, drvRef: claim.payload.drvRef, signer: claim.signer, challenger: tx.author,
    claimedOutput: claim.payload.outputRef, recomputedOutput: prior !== null ? prior.recomputedOutput : null,
    status: refuted ? 'claim-refuted' : 'claim-upheld', openedAtMs: prior !== null ? prior.openedAtMs : tx.authorTimestampMs, opId: tx.opId,
    votes: {}, runtimes: [], evidence: prior !== null && Array.isArray(prior.evidence) ? prior.evidence : [],
    rounds: prior === null || prior.status === 'open' ? rounds : rounds.concat([{
      votes: prior.votes, runtimes: Array.isArray(prior.runtimes) ? prior.runtimes : [], status: prior.status,
      resolvedOutput: prior.resolvedOutput === undefined ? null : prior.resolvedOutput,
      sanctioned: Array.isArray(prior.sanctioned) ? prior.sanctioned : [], closedAtMs: tx.authorTimestampMs,
    }]),
    resolvedOutput: refuted ? null : claim.payload.outputRef, resolvedAtMs: tx.authorTimestampMs, sanctioned,
    proof: { key: proofKey, index: v.proof.index, steps: claim.payload.steps, reason: typeof verdict.reason === 'string' ? verdict.reason : null, by: tx.author },
  };
  next.challenges[id] = entry;
  for (const x of sanctioned) sanction(next, events, x.signer, x.reason, entry, tx);
  events.push({ topic: '$builders.resolved', payload: { challenge: id, status: entry.status, output: entry.resolvedOutput, proof: true } });
  return { ok: true, state: next, events };
}

/**
 * Fault, not fraud: an administrator declares that settled verdicts were caused by a known bug in
 * \`fn\` (a reducer, replay function, bundler or verifier, by hash). Everyone those verdicts
 * sanctioned is pardoned, no one is sanctioned instead, and \`faults[fn]\` flags every derivation
 * using it for re-verification under the fixed version.
 */
function isSealedEngineRef(ctx, fnRef) {
  const seals = ctx.topic('$seals');
  if (!seals || typeof seals !== 'object' || !seals.specs || typeof seals.specs !== 'object') return false;
  for (const topicSpecs of Object.values(seals.specs)) {
    if (!topicSpecs || typeof topicSpecs !== 'object') continue;
    for (const spec of Object.values(topicSpecs)) {
      if (spec && typeof spec === 'object' && (spec.engineRef === fnRef || spec.buildEngineRef === fnRef)) return true;
    }
  }
  return false;
}

function sealedEngineForChallenge(ctx, c) {
  const seals = ctx.topic('$seals');
  const reducers = ctx.topic('$reducers');
  if (!seals || typeof seals !== 'object' || !seals.specs || typeof seals.specs !== 'object') return null;
  if (!reducers || typeof reducers !== 'object' || !reducers.topics || typeof reducers.topics !== 'object') return null;
  for (const [topic, topicSpecs] of Object.entries(seals.specs)) {
    if (!topicSpecs || typeof topicSpecs !== 'object') continue;
    const binding = reducers.topics[topic];
    if (!binding || typeof binding !== 'object') continue;
    const modRef = resolvedBindingModule(reducers, binding);
    for (const [specId, spec] of Object.entries(topicSpecs)) {
      if (!spec || typeof spec !== 'object' || spec.governance !== 'sealed') continue;
      if (binding.verifications && typeof binding.verifications === 'object') {
        const vref = binding.verifications[specId];
        if (vref && typeof vref === 'object' && vref.drvRef === c.drvRef && vref.outputRef === c.claimedOutput) {
          return typeof spec.engineRef === 'string' ? spec.engineRef : null;
        }
      }
      if (spec.kind === 'lean-cert' && typeof binding.derivation === 'string' && modRef === c.claimedOutput && binding.derivation === c.drvRef) {
        return typeof spec.buildEngineRef === 'string' ? spec.buildEngineRef : '';
      }
    }
  }
  return null;
}

function fault(cur, input, tx, ctx) {
  if (typeof input.fn !== 'string' || !CAS_REF.test(input.fn)) return { ok: false, code: 'invalid_fault_fn' };
  const ids = Array.isArray(input.challenges) ? input.challenges : [];
  if (ids.length > 256) return { ok: false, code: 'invalid_fault_challenges' };
  if (ids.length === 0 && isSealedEngineRef(ctx, input.fn)) {
    return { ok: false, code: 'fault_requires_challenges_for_sealed_engine' };
  }
  if (input.notes !== undefined && (typeof input.notes !== 'string' || input.notes.length > 1024)) return { ok: false, code: 'invalid_fault_notes' };
  if (Object.keys(cur.faults).length >= MAX_FAULTS && !Object.prototype.hasOwnProperty.call(cur.faults, input.fn)) return { ok: false, code: 'fault_limit' };
  const next = { ...cur, challenges: { ...cur.challenges } };
  const events = [];
  for (const id of ids) {
    if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(next.challenges, id)) return { ok: false, code: 'challenge_not_found' };
    const c = next.challenges[id];
    if (c.status === 'open') return { ok: false, code: 'challenge_open' };
    if (c.status === 'faulted') continue;
    const requiredEngine = sealedEngineForChallenge(ctx, c);
    if (requiredEngine !== null && requiredEngine !== input.fn) {
      return { ok: false, code: 'fault_engine_mismatch' };
    }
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
    const action = input.action === undefined ? 'configure' : input.action;
    if (action === 'challenge') return challenge(cur, input, tx, ctx);
    if (action === 'attest') return attest(cur, input, tx, ctx);
    if (action === 'reopen') return reopen(cur, input, tx, ctx);
    if (action === 'prove') return prove(cur, input, tx, ctx);
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
    if (action === 'fault') return fault(cur, input, tx, ctx);
    if (action === 'pardon') {
      if (typeof input.signer !== 'string' || !isDistrusted(cur, input.signer)) return { ok: false, code: 'not_distrusted' };
      const next = { ...cur };
      const entry = cur.distrusted[input.signer];
      const distrusted = { ...cur.distrusted };
      delete distrusted[input.signer];
      next.distrusted = distrusted;
      for (const role of Array.isArray(entry.revokedRoles) ? entry.revokedRoles : []) next[role] = uniqueSortedHex(next[role].concat([input.signer]));
      logSanction(next, { action: 'pardon', signer: input.signer, by: tx.author, atMs: tx.authorTimestampMs, opId: tx.opId });
      return { ok: true, state: next, events: [{ topic: '$builders.pardoned', payload: { signer: input.signer } }] };
    }
    if (action === 'addBuilder' || action === 'removeBuilder') {
      if (typeof input.publicKey !== 'string' || !SIGNING_KEY_HEX.test(input.publicKey)) return { ok: false, code: 'invalid_builder_key' };
      const builders = action === 'addBuilder'
        ? uniqueSortedHex(cur.builders.concat([input.publicKey]))
        : cur.builders.filter(k => k !== input.publicKey);
      return { ok: true, state: { ...cur, builders }, events: [{ topic: '$builders.updated', payload: { threshold: cur.threshold, quorum: cur.quorum } }] };
    }
    if (action === 'setTopicPolicy') {
      if (!validPolicyTopicName(input.topic)) return { ok: false, code: 'invalid_topic_policy' };
      const norm = normalizeTopicPolicy(input.policy, true);
      if (norm === null) return { ok: false, code: 'invalid_topic_policy' };
      const topicPolicies = { ...(cur.topicPolicies || {}), [input.topic]: norm };
      if (Object.keys(topicPolicies).length > MAX_TOPIC_POLICIES) return { ok: false, code: 'topic_policy_limit' };
      return {
        ok: true,
        state: { ...cur, topicPolicies },
        events: [{ topic: '$builders.topic_policy_set', payload: { topic: input.topic } }],
      };
    }
    if (action === 'removeTopicPolicy') {
      if (!validPolicyTopicName(input.topic)) return { ok: false, code: 'invalid_topic_policy' };
      const prev = cur.topicPolicies || {};
      if (!Object.prototype.hasOwnProperty.call(prev, input.topic)) return { ok: false, code: 'topic_policy_not_found' };
      const topicPolicies = { ...prev };
      delete topicPolicies[input.topic];
      const next = { ...cur };
      if (Object.keys(topicPolicies).length > 0) next.topicPolicies = topicPolicies;
      else delete next.topicPolicies;
      return {
        ok: true,
        state: next,
        events: [{ topic: '$builders.topic_policy_removed', payload: { topic: input.topic } }],
      };
    }
    if (action !== 'configure' && action !== 'setPolicy') return { ok: false, code: 'unknown_builders_action' };
    const next = configure(cur, input);
    if (next === null) return { ok: false, code: 'invalid_builders_input' };
    return { ok: true, state: next, events: [{ topic: '$builders.updated', payload: { threshold: next.threshold, quorum: next.quorum } }] };
  },
  query(state, input) {
    const cur = normalize(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'distrusted') {
        if (typeof input.signer === 'string') return isDistrusted(cur, input.signer);
        return Object.keys(cur.distrusted).sort();
      }
      if (input.kind === 'challenge' && typeof input.id === 'string') {
        return Object.prototype.hasOwnProperty.call(cur.challenges, input.id) ? cur.challenges[input.id] : null;
      }
      if (input.kind === 'faults') return cur.faults;
      if (input.kind === 'openChallenges') {
        return Object.keys(cur.challenges).filter(k => cur.challenges[k].status === 'open').sort();
      }
      if (input.kind === 'topicPolicies') return cur.topicPolicies || {};
      if (input.kind === 'topicPolicy' && typeof input.topic === 'string') {
        const raw = resolveTopicPolicy(cur, input.topic);
        return raw === null ? null : effectiveTopicPolicy(cur, input.topic, raw);
      }
    }
    return cur;
  },
};

function verifyRefAgainstPolicy(cfg, ctx, ref, drvRef, policy, attestations, detailPrefix) {
  if (policy.requireMountApproval) {
    const found = ctx.mountQuery(policy.requireMountApproval, 'packages', { query: 'resolveByHash', arguments: { pkgRef: ref } });
    if (!found || found.revoked) {
      return { ok: false, code: 'mount_approval_required', detail: 'Package not approved in mount ' + policy.requireMountApproval + ': ' + ref };
    }
  }
  if (policy.authorities.length === 0) {
    return { ok: false, code: 'authority_keys_required', detail: detailPrefix + ref };
  }
  const buildSigners = new Set();
  const auditSigners = new Set();
  for (const att of attestations) {
    if (verifiedClaim(att) === null || isDistrusted(cfg, att.signer)) continue;
    if (att.payload.kind === 'build' && att.payload.outputRef === ref && policy.authorities.includes(att.signer) &&
        (drvRef === undefined || drvRef === att.payload.drvRef)) {
      buildSigners.add(att.signer);
    }
    if (att.payload.kind === 'audit' && att.payload.outputRef === ref && policy.auditors.includes(att.signer)) {
      if (att.payload.verdict === 'revoked') {
        return { ok: false, code: 'package_revoked', detail: 'Package revoked by trusted auditor: ' + ref };
      }
      if (att.payload.verdict === 'approved') auditSigners.add(att.signer);
    }
  }
  if (buildSigners.size < policy.threshold) {
    return { ok: false, code: 'build_attestation_threshold_unmet', detail: 'Need ' + policy.threshold + ' builder attestations for ' + ref };
  }
  if (policy.requireAudit && auditSigners.size < 1) {
    return { ok: false, code: 'audit_attestation_required', detail: 'Need approved auditor attestation for ' + ref };
  }
  return { ok: true };
}

/**
 * Governed $reducers policy that accepts upgrades either from an administrator
 * OR via M-of-N verified build claims from $builders builders (never distrusted ones), plus
 * optional audit claims and a mounted Registry approval. Per-topic entries in
 * \`$builders.topicPolicies\` (or \`'*'\`) can lock individual topics to trusted authorities so that
 * not even log administrators can bypass attestations or delete the protected topic.
 */
export const attestedReducers = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const admin = isAdmin(ctx, tx.author);
    if (!admin && reducersPolicyChange(state, input)) {
      return { ok: false, code: 'admin_required', detail: 'Only administrators may change fuel policy, the unmetered allowlist or quarantines' };
    }
    const cfg = normalize(ctx.topic('$builders'));
    const prevImports = (state && state.imports && typeof state.imports === 'object') ? state.imports : {};
    const inputImports = (input.imports && typeof input.imports === 'object') ? input.imports : {};
    const nextImports = { ...prevImports };
    const changedImportSpecs = new Set();
    const addedOrChangedImportRefs = [];
    for (const [spec, v] of Object.entries(inputImports)) {
      if (v === null) {
        if (!admin) return { ok: false, code: 'admin_required', detail: 'Only administrators may delete imports' };
        delete nextImports[spec];
        changedImportSpecs.add(spec);
      } else {
        if (prevImports[spec] !== v) {
          changedImportSpecs.add(spec);
          if (typeof v === 'string' && CAS_REF.test(v)) addedOrChangedImportRefs.push({ spec, ref: v });
        }
        nextImports[spec] = v;
      }
    }

    const prevTopics = (state && state.topics && typeof state.topics === 'object') ? state.topics : {};
    const inputTopics = (input.topics && typeof input.topics === 'object') ? input.topics : {};
    const attestations = Array.isArray(input.attestations) ? input.attestations : [];

    // Validate derivation & verification metadata on every incoming topic binding.
    const provenance = {};
    for (const [topicName, binding] of Object.entries(inputTopics)) {
      if (binding === null) continue;
      if (!binding || typeof binding !== 'object' || typeof binding.module !== 'string') continue;
      const ref = CAS_REF.test(binding.module) ? binding.module : (typeof nextImports[binding.module] === 'string' ? nextImports[binding.module] : null);
      if (binding.derivation !== undefined) {
        if (typeof binding.derivation !== 'string' || !CAS_REF.test(binding.derivation) || ref === null) {
          return { ok: false, code: 'invalid_binding_derivation', detail: topicName };
        }
        provenance[ref] = binding.derivation;
      }
      if (binding.verifications !== undefined) {
        if (!binding.verifications || typeof binding.verifications !== 'object' || Array.isArray(binding.verifications)) {
          return { ok: false, code: 'invalid_binding_verifications', detail: topicName };
        }
        for (const [specId, vref] of Object.entries(binding.verifications)) {
          if (!vref || typeof vref !== 'object' || typeof vref.drvRef !== 'string' || !CAS_REF.test(vref.drvRef) ||
              typeof vref.outputRef !== 'string' || !CAS_REF.test(vref.outputRef)) {
            return { ok: false, code: 'invalid_binding_verifications', detail: topicName + ':' + specId };
          }
          if (cfg.requireVerifiable.verifications === true && !derivationVerifiable(vref.drvRef)) {
            return { ok: false, code: 'verification_not_verifiable', detail: topicName + ':' + specId };
          }
        }
      }
    }

    // Gather every topic directly named in input.topics OR indirectly affected by a changed import alias.
    const affectedTopics = new Set(Object.keys(inputTopics));
    if (changedImportSpecs.size > 0) {
      for (const [topicName, binding] of Object.entries(prevTopics)) {
        if (binding && typeof binding === 'object' && typeof binding.module === 'string' && changedImportSpecs.has(binding.module)) {
          affectedTopics.add(topicName);
        }
      }
    }

    const unprotectedNewRefs = [];
    const checkedImportSpecs = new Set();
    let protectedUpgradesVerified = 0;

    for (const topicName of Array.from(affectedTopics).sort()) {
      const rawPolicy = resolveTopicPolicy(cfg, topicName);
      const eff = rawPolicy === null ? null : effectiveTopicPolicy(cfg, topicName, rawPolicy);
      const protectedNoBypass = eff !== null && !eff.allowAdminBypass;
      const hasInputTopic = Object.prototype.hasOwnProperty.call(inputTopics, topicName);
      const incoming = hasInputTopic ? inputTopics[topicName] : undefined;

      if (hasInputTopic && incoming === null) {
        if (!admin) return { ok: false, code: 'admin_required', detail: 'Only administrators may remove topic ' + topicName };
        if (protectedNoBypass) return { ok: false, code: 'protected_topic_cannot_delete', detail: topicName };
        continue;
      }

      const prevBinding = Object.prototype.hasOwnProperty.call(prevTopics, topicName) ? prevTopics[topicName] : null;
      const nextBinding = hasInputTopic ? incoming : prevBinding;
      const prevRef = resolvedBindingModule({ imports: prevImports }, prevBinding);
      const nextRef = resolvedBindingModule({ imports: nextImports }, nextBinding);
      if (nextBinding && typeof nextBinding.module === 'string' && !CAS_REF.test(nextBinding.module)) {
        checkedImportSpecs.add(nextBinding.module);
      }

      if (protectedNoBypass) {
        if (eff.adminSubmitOnly && !admin) {
          return { ok: false, code: 'admin_required', detail: 'Only administrators may submit upgrades for ' + topicName };
        }
        if (nextRef === null || !CAS_REF.test(nextRef)) {
          return { ok: false, code: 'protected_topic_invalid_module', detail: topicName };
        }
        if (nextRef !== prevRef) {
          const drvRef = nextBinding && typeof nextBinding.derivation === 'string' ? nextBinding.derivation : undefined;
          if (eff.requireVerifiable) {
            if (drvRef === undefined) return { ok: false, code: 'derivation_required', detail: topicName };
            if (!derivationVerifiable(drvRef)) return { ok: false, code: 'derivation_not_verifiable', detail: topicName };
          }
          const check = verifyRefAgainstPolicy(cfg, ctx, nextRef, drvRef, eff, attestations, topicName + ':');
          if (!check.ok) return check;
          protectedUpgradesVerified++;
        } else if (!admin) {
          return { ok: false, code: 'admin_or_attestation_required', detail: topicName };
        }
      } else {
        if (!admin && topicName.startsWith('$')) {
          return { ok: false, code: 'admin_required', detail: 'Only administrators may modify control topic ' + topicName };
        }
        if (hasInputTopic && cfg.requireVerifiable.reducers && !topicName.startsWith('$')) {
          const drvRef = nextBinding && typeof nextBinding.derivation === 'string' ? nextBinding.derivation : undefined;
          if (drvRef === undefined) return { ok: false, code: 'derivation_required', detail: topicName };
          if (!derivationVerifiable(drvRef)) return { ok: false, code: 'derivation_not_verifiable', detail: topicName };
        }
        if (nextRef !== null && CAS_REF.test(nextRef) && (nextRef !== prevRef || (hasInputTopic && CAS_REF.test(nextBinding.module)))) {
          unprotectedNewRefs.push({ ref: nextRef, drvRef: nextBinding && typeof nextBinding.derivation === 'string' ? nextBinding.derivation : provenance[nextRef] });
        }
      }
    }

    // Any newly staged/updated import not yet bound to an affected topic.
    const wildcardRaw = cfg.topicPolicies && Object.prototype.hasOwnProperty.call(cfg.topicPolicies, '*') ? cfg.topicPolicies['*'] : null;
    const wildcardEff = wildcardRaw === null ? null : effectiveTopicPolicy(cfg, '*', wildcardRaw);
    for (const item of addedOrChangedImportRefs) {
      if (checkedImportSpecs.has(item.spec)) continue;
      if (wildcardEff !== null && !wildcardEff.allowAdminBypass) {
        if (wildcardEff.adminSubmitOnly && !admin) {
          return { ok: false, code: 'admin_required', detail: 'Only administrators may update specifier ' + item.spec };
        }
        const check = verifyRefAgainstPolicy(cfg, ctx, item.ref, provenance[item.ref], wildcardEff, attestations, item.spec + ':');
        if (!check.ok) return check;
        protectedUpgradesVerified++;
      } else {
        unprotectedNewRefs.push({ ref: item.ref, drvRef: provenance[item.ref] });
      }
    }

    // Global mount approval applies to every unprotected new ref (admins and non-admins alike).
    if (cfg.requireMountApproval && unprotectedNewRefs.length > 0) {
      for (const item of unprotectedNewRefs) {
        const found = ctx.mountQuery(cfg.requireMountApproval, 'packages', { query: 'resolveByHash', arguments: { pkgRef: item.ref } });
        if (!found || found.revoked) {
          return { ok: false, code: 'mount_approval_required', detail: 'Package not approved in mount ' + cfg.requireMountApproval + ': ' + item.ref };
        }
      }
    }

    if (!admin) {
      if (unprotectedNewRefs.length === 0 && protectedUpgradesVerified === 0) {
        return { ok: false, code: 'admin_or_attestation_required' };
      }
      if (unprotectedNewRefs.length > 0) {
        if (cfg.builders.length === 0) return { ok: false, code: 'admin_or_attestation_required' };
        const defaultPolicy = {
          authorities: cfg.builders,
          auditors: cfg.auditors,
          threshold: cfg.threshold,
          requireAudit: cfg.requireAudit,
          requireMountApproval: null,
          requireVerifiable: false,
        };
        for (const item of unprotectedNewRefs) {
          const check = verifyRefAgainstPolicy(cfg, ctx, item.ref, item.drvRef, defaultPolicy, attestations, '');
          if (!check.ok) return check;
        }
      }
    }

    const res = reducersUpdate(state, input);
    if (!res.ok) return res;
    const events = [{ topic: '$reducers.updated', payload: { author: tx.author, attested: !admin || protectedUpgradesVerified > 0 } }];
    if (res.quarantined.length > 0) events.push({ topic: '$reducers.quarantined', payload: { author: tx.author, opIds: res.quarantined } });
    return { ok: true, state: res.state, events };
  },
};
`.trimStart()
