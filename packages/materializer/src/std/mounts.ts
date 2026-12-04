export const STD_MOUNTS_SOURCE = `
import { verifyMLDSA65, canonicalJson } from 'chronolog:crypto';

const HEX32 = /^[0-9a-f]{64}$/;
const SIGNATURE_HEX = /^[0-9a-f]{6618}$/;
const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;

function isAdmin(ctx, actor) {
  return ctx.can('administrator', actor);
}

export const verifiedMounts = {
  reduce(state, tx, ctx) {
    const cur = state && typeof state === 'object' && state.mounts && typeof state.mounts === 'object'
      ? { mounts: { ...state.mounts } }
      : { mounts: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_mount_input' };
    const action = input.action || 'update';
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    if (!name || name.length > 128 || name === '__proto__' || name === 'constructor' || name === 'prototype') return { ok: false, code: 'invalid_mount_name' };

    if (action === 'remove') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      delete cur.mounts[name];
      return { ok: true, state: cur, events: [{ topic: '$mounts.removed', payload: { name } }] };
    }

    if (action === 'configure') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      if (typeof input.logId !== 'string' || !HEX32.test(input.logId)) return { ok: false, code: 'invalid_log_id' };
      const signers = Array.isArray(input.trustedSigners)
        ? Array.from(new Set(input.trustedSigners.filter(k => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))).sort()
        : [];
      const candidate = Object.prototype.hasOwnProperty.call(cur.mounts, name) ? cur.mounts[name] : null;
      const prev = candidate && candidate.logId === input.logId ? candidate : null;
      cur.mounts[name] = {
        logId: input.logId,
        privateLog: prev ? prev.privateLog : true,
        stateRoot: prev ? prev.stateRoot : null,
        topics: prev ? prev.topics : {},
        executionState: prev ? prev.executionState : {},
        casRoots: prev ? prev.casRoots : [],
        trustedSigners: signers,
        attestedBy: prev ? prev.attestedBy : null,
        updatedAtMs: tx.authorTimestampMs,
      };
      return { ok: true, state: cur, events: [{ topic: '$mounts.configured', payload: { name, logId: input.logId } }] };
    }

    if (action === 'update') {
      const prev = Object.prototype.hasOwnProperty.call(cur.mounts, name) ? cur.mounts[name] : null;
      const logId = typeof input.logId === 'string' ? input.logId : (prev ? prev.logId : '');
      const stateRoot = typeof input.stateRoot === 'string' ? input.stateRoot : '';
      const topics = input.topics && typeof input.topics === 'object' && !Array.isArray(input.topics) ? input.topics : null;
      const privateLog = input.privateLog;
      const execution = input.executionState;
      if (!HEX32.test(logId) || !HEX32.test(stateRoot) || !topics || typeof privateLog !== 'boolean' ||
          !execution || typeof execution !== 'object' || Array.isArray(execution) ||
          Object.keys(execution).some(key => key !== 'public' || typeof execution[key] !== 'string' || !CAS_REF.test(execution[key])) ||
          (privateLog && Object.keys(topics).some(topic => !topic.startsWith('$')))) {
        return { ok: false, code: 'invalid_mount_snapshot' };
      }
      const executionState = { ...execution };
      if (prev && prev.logId !== logId) return { ok: false, code: 'mount_log_id_mismatch' };
      const authorIsAdmin = isAdmin(ctx, tx.author);
      const trustedSigners = Array.isArray(input.trustedSigners) && authorIsAdmin
        ? Array.from(new Set(input.trustedSigners.filter(k => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))).sort()
        : (prev && Array.isArray(prev.trustedSigners) ? prev.trustedSigners : []);

      let attestedBy = null;
      if (typeof input.signer === 'string' && typeof input.signature === 'string') {
        if (!SIGNING_KEY_HEX.test(input.signer) || !SIGNATURE_HEX.test(input.signature)) {
          return { ok: false, code: 'invalid_mount_signature' };
        }
        if (!authorIsAdmin && (!prev || trustedSigners.length === 0 || !trustedSigners.includes(input.signer))) {
          return { ok: false, code: 'untrusted_mount_signer' };
        }
        if (trustedSigners.length > 0 && !trustedSigners.includes(input.signer)) {
          return { ok: false, code: 'untrusted_mount_signer' };
        }
        const msg = 'chronolog/mount/v2:' + canonicalJson({ logId, privateLog, stateRoot, topics, executionState });
        if (!verifyMLDSA65(input.signer, msg, input.signature)) {
          return { ok: false, code: 'mount_signature_failed' };
        }
        attestedBy = input.signer;
      } else if (!authorIsAdmin) {
        return { ok: false, code: 'mount_authorization_required' };
      }

      const suppliedRoots = Array.isArray(input.casRoots)
        ? Array.from(new Set(input.casRoots.filter(h => typeof h === 'string' && (HEX32.test(h) || /^cas:sha256-[0-9a-f]{64}$/.test(h))))).sort()
        : [];
      const casRoots = Array.from(new Set(suppliedRoots.concat(Object.values(executionState)))).sort();
      cur.mounts[name] = {
        logId,
        privateLog,
        stateRoot,
        topics,
        executionState,
        casRoots,
        trustedSigners,
        attestedBy,
        updatedAtMs: tx.authorTimestampMs,
      };
      return {
        ok: true,
        state: cur,
        events: [{ topic: '$mounts.updated', payload: { name, logId, stateRoot, attestedBy } }],
      };
    }

    return { ok: false, code: 'unknown_mount_action' };
  },
  query(state, input) {
    const mounts = state && typeof state === 'object' && state.mounts && typeof state.mounts === 'object' ? state.mounts : {};
    if (input && typeof input === 'object' && typeof input.name === 'string') {
      return Object.prototype.hasOwnProperty.call(mounts, input.name) ? mounts[input.name] : null;
    }
    return { mounts };
  },
};
`.trimStart()
