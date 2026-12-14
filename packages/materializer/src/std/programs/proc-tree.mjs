import { canonicalJson, sha256 } from 'chronolog:crypto';
import { derive } from 'chronolog:derive';
import { componentProgram } from 'chronolog/reducer';

/**
 * `chronolog/proc-tree` (`chronolog-proc-spec/v1`): Declarative Process Tree Reducer.
 *
 * Manages an entire tree of ephemeral and resident Wasm/WASI processes inside ONE topic
 * (no per-child authority `bindTopic` required!), with:
 * - Declarative `spawn` specifying `lifecycle` (`ephemeral` | `resident`), deterministic `halt`
 *   policy (`runToCompletion` | `quantum` with `quantumFuel`, `maxFuel`, `fuelPolicy`, `onSuspend`),
 *   and fine-grained per-process `permissions` (`compute`, `deliver`, `signal`, `fork`).
 * - Deterministic `deliver` inbox (`stdin` | `message`) driving incoming information into a
 *   suspended continuation (with optional immediate `step: true` in the same fact).
 * - Catchable interrupts & hard kills via `signal` (`SIGINT`, `SIGTERM`, `SIGUSR1`, `SIGHUP`, `SIGKILL`).
 * - Permissioned continuation stepping (`step`) with continuation fencing and 4 KiB Merkle-paged
 *   `ramRoot` + `checkpointRoot` + optional atomic `vfs.applyFrom` (`driveOutput`).
 * - O(1) CoW `fork` cloning a child PID sharing `checkpointRoot` & `ramRoot` with zero bytes copied.
 * - Optional `spawn` `packages` (name -> content ref): mounted read-only at `/pkg/<name>` over the
 *   descriptor's own, as for a one-shot run. They are part of the process (`stateRoot`) and of
 *   every step's inputs, and a fork keeps them.
 */

export const PROC_TREE_FORMAT = 'chronolog-proc-tree/v1';
export const PROC_SPEC_FORMAT = 'chronolog-proc-spec/v1';
const MAX_PROCS = 256;
const MAX_INBOX = 128;
const MAX_REMEMBERED = 128;
const PID_RE = /^[A-Za-z0-9._-]{1,64}$/u;

const SIGNAL_NUMBERS = {
  SIGHUP: 1,
  SIGINT: 2,
  SIGQUIT: 3,
  SIGKILL: 9,
  SIGUSR1: 10,
  SIGUSR2: 12,
  SIGTERM: 15,
  SIGWINCH: 28,
};

function parseTty(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const cols = Number.isSafeInteger(raw.cols) && raw.cols > 0 ? Math.min(512, raw.cols) : 80;
  const rows = Number.isSafeInteger(raw.rows) && raw.rows > 0 ? Math.min(256, raw.rows) : 24;
  return {
    cols,
    rows,
    ...(raw.raw === true ? { raw: true } : {}),
    ...(raw.echo === true ? { echo: true } : {}),
    ...(raw.blockingStdin === false ? { blockingStdin: false } : {}),
  };
}

// The guest owns its terminal mode: publish what the last quantum left so terminals can follow it.
function withMode(tty, mode) {
  if (!tty || !mode || typeof mode !== 'object') return tty;
  return parseTty({ cols: tty.cols, rows: tty.rows, raw: mode.raw === true, echo: mode.echo === true,
    ...(tty.blockingStdin === false ? { blockingStdin: false } : {}) });
}

function normalizeState(state) {
  if (!state || typeof state !== 'object' || state.format !== PROC_TREE_FORMAT) {
    return {
      format: PROC_TREE_FORMAT,
      drive: 'vfs',
      procs: {},
      order: [],
      driveOutput: null,
    };
  }
  return {
    format: PROC_TREE_FORMAT,
    drive: typeof state.drive === 'string' ? state.drive : 'vfs',
    procs: { ...(state.procs || {}) },
    order: Array.isArray(state.order) ? state.order.slice() : [],
    driveOutput: null,
  };
}

function principalOf(tx) {
  return typeof tx.account === 'string' && tx.account !== '' ? tx.account : String(tx.author);
}

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function parseRule(raw, fallback) {
  if (raw === undefined || raw === null) return fallback;
  if (raw === 'owner' || raw === 'writers' || raw === 'admins' || raw === 'anyone') return raw;
  if (typeof raw === 'object' && !Array.isArray(raw) && Array.isArray(raw.principals)) {
    const list = raw.principals.filter(p => typeof p === 'string' && p.length > 0).slice(0, 64);
    return { principals: list };
  }
  return null;
}

function checkPermission(rule, proc, tx, ctx) {
  if (ctx.can('administrator', tx.author)) return true;
  const who = principalOf(tx);
  if (rule === 'anyone') return true;
  if (rule === 'owner') return who === proc.owner || tx.author === proc.ownerKey;
  if (rule === 'writers') return canWrite(ctx, tx);
  if (rule === 'admins') return false;
  if (rule && typeof rule === 'object' && Array.isArray(rule.principals)) {
    return rule.principals.includes(who) || rule.principals.includes(String(tx.author));
  }
  return false;
}

function resolveDescriptor(ctx, requested) {
  const list = ctx.config && ctx.config.derive && Array.isArray(ctx.config.derive.descriptors)
    ? ctx.config.derive.descriptors
    : [];
  if (typeof requested === 'string' && requested.length > 0) {
    return list.includes(requested) ? requested : null;
  }
  return typeof list[0] === 'string' ? list[0] : null;
}

function parseHalt(raw) {
  const h = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const mode = h.mode === 'runToCompletion' ? 'runToCompletion' : 'quantum';
  const fuelPolicy = h.fuelPolicy === 'per-transition' ? 'per-transition' : 'lifetime';
  const maxFuel = Number.isSafeInteger(h.maxFuel) && h.maxFuel > 0 ? h.maxFuel : 1_000_000;
  const quantumFuel = mode === 'runToCompletion'
    ? maxFuel
    : (Number.isSafeInteger(h.quantumFuel) && h.quantumFuel > 0 ? Math.min(h.quantumFuel, maxFuel) : Math.min(50_000, maxFuel));
  const onSuspend = h.onSuspend === 'abort' ? 'abort' : 'checkpoint';
  return { mode, fuelPolicy, maxFuel, quantumFuel, onSuspend };
}

// Missing fields inherit the ceiling. Empty arrays revoke a capability.
// Treat paths as complete segments so /mnt/bot cannot match /mnt/bot-2.
function attenuate(ceiling, request) {
  if (request === undefined) return ceiling;
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Object.keys(request).some(k => !['vfsAllow', 'topicWrites', 'fuelBudget'].includes(k))) return null;
  const result = { ...ceiling };
  for (const kind of ['vfsAllow', 'topicWrites']) {
    if (request[kind] === undefined) continue;
    const list = request[kind];
    if (!Array.isArray(list) || list.length > 64) return null;
    const values = [];
    for (let value of list) {
      if (typeof value !== 'string' || !value || value.length > 1024) return null;
      if (kind === 'vfsAllow') {
        value = value.replace(/\/$/u, '');
        if (!(value === '/mnt' || value.startsWith('/mnt/')) || value.includes('\0') || value.includes('\\') ||
            value.slice(1).split('/').some(p => !p || p === '.' || p === '..' || p.length > 255)) return null;
        if (ceiling.vfsAllow && !ceiling.vfsAllow.some(p => value === p || value.startsWith(p + '/'))) return null;
      } else if (!/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/u.test(value) ||
                 (ceiling.topicWrites && !ceiling.topicWrites.includes(value))) return null;
      if (!values.includes(value)) values.push(value);
    }
    result[kind] = values.sort();
  }
  if (request.fuelBudget !== undefined) {
    if (!Number.isSafeInteger(request.fuelBudget) || request.fuelBudget < 1 ||
        (ceiling.fuelBudget !== undefined && request.fuelBudget > ceiling.fuelBudget)) return null;
    result.fuelBudget = request.fuelBudget;
  }
  return result;
}

// Read-only `/pkg/<name>` mounts, as a one-shot run's input packages: name -> content ref.
const PKG_NAME_RE = /^[A-Za-z0-9._+-]{1,64}$/u;
const MAX_PACKAGES = 256;

function parsePackages(raw) {
  if (raw === undefined) return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const names = Object.keys(raw).sort();
  if (names.length > MAX_PACKAGES) return undefined;
  const out = {};
  for (const name of names) {
    if (!PKG_NAME_RE.test(name) || typeof raw[name] !== 'string' || !CHECKPOINT_REF.test(raw[name])) return undefined;
    out[name] = raw[name];
  }
  return names.length > 0 ? out : null;
}

const STEP_HISTORY_LIMIT = 64;
const STEP_STDOUT_LIMIT = 8192;
const CHECKPOINT_REF = /^cas:sha256-[a-f0-9]{64}$/;

function boundedStdout(raw) {
  if (typeof raw !== 'string') return '';
  return raw.length > STEP_STDOUT_LIMIT ? raw.slice(-STEP_STDOUT_LIMIT) : raw;
}

function stepRecord(proc, tx) {
  return { step: proc.step, stepId: tx.opId, checkpointRoot: proc.checkpointRoot,
    ramRoot: proc.ramRoot, frame: proc.frame, stdout: boundedStdout(proc.stdout), timeMs: proc.lastTimeMs };
}

function rememberStep(proc, tx) {
  proc.stepHistory = [...(proc.stepHistory ?? []).slice(1 - STEP_HISTORY_LIMIT), stepRecord(proc, tx)];
}

function canStageDriveCommand(c, allowed) {
  const path = c?.arguments?.path;
  if (!['writeFile', 'delete', 'mkdir'].includes(c?.command) || typeof path !== 'string' ||
      !path.startsWith('/') || path.includes('\0') || path.includes('\\') ||
      path.slice(1).split('/').some(part => !part || part === '.' || part === '..' || part.length > 255)) return false;
  const mounted = '/mnt' + path;
  return allowed === undefined || allowed.some(prefix => mounted === prefix || mounted.startsWith(prefix + '/'));
}

function stageWrites(cur, ran, tx) {
  const topics = ran.proc.capabilities?.topicWrites;
  if (ran.driveCommands.length > 0) {
    cur.driveOutput = { opId: tx.opId, commands: ran.driveCommands, ...(topics ? { topics } : {}) };
  }
  if (ran.writes) cur.staged = { opId: tx.opId, topics: ran.writes };
}

function computeProcRoot(p) {
  return sha256(JSON.stringify({
    pid: p.pid,
    status: p.status,
    lifecycle: p.lifecycle,
    incarnation: p.incarnation,
    step: p.step,
    checkpointRoot: p.checkpointRoot,
    ramRoot: p.ramRoot,
    exitCode: p.exitCode,
    inboxLen: p.inbox.length,
    waitReason: p.waitReason,
    httpRequest: p.httpRequest ?? null,
    capabilities: p.capabilities ?? {},
    ...(p.packages ? { packages: p.packages } : {}),
  }));
}

function matchesFence(proc, fence) {
  return proc.pendingContinuation && fence && typeof fence === 'object' &&
    fence.incarnation === proc.incarnation &&
    fence.expectedCheckpointRoot === proc.checkpointRoot &&
    fence.consumedStepId === proc.pendingContinuation.stepId &&
    proc.consumedSteps[fence.consumedStepId] !== true;
}

// Only the process owner releases its HTTP request: their own tab asks them,
// fetches, and records the decision and the observation in one receipt. The
// receipt is signed by the fact that delivers it and names that device as its
// `signer`. Administrators get no special standing here, so no device runs
// requests on behalf of other members.
export const HTTP_RECEIPT_FORMAT = 'chronolog-http-response/v2';
const HTTP_RECEIPT_KEYS = ['format', 'id', 'requestDigest', 'origin', 'approval', 'via', 'fetchedAtMs', 'signer', 'logId',
  'status', 'sha256', 'headers', 'base64', 'bodyRef', 'content', 'error'];
// A refusal is the owner's `denied` or the gateway's `invalid` (a request it
// would not show); fetch errors follow an approval.
const HTTP_REFUSALS = ['denied', 'invalid'];
const HTTP_FETCH_ERRORS = ['blocked', 'network', 'timeout', 'redirect', 'too_large', 'rate_limited', 'uncertain'];

/** The lower-cased scheme and authority of an `https:` request URL, as the gateway shows it in its prompt. */
export function httpRequestOrigin(url) {
  const m = typeof url === 'string' ? /^https:\/\/([^/?#\\]+)/u.exec(url) : null;
  return m ? 'https://' + m[1].toLowerCase() : null;
}

function receiptData(input, request, tx, ctx) {
  try {
    const receipt = typeof input.data === 'string' ? JSON.parse(input.data) : input.data;
    if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) ||
        Object.keys(receipt).some(k => !HTTP_RECEIPT_KEYS.includes(k)) ||
        receipt.format !== HTTP_RECEIPT_FORMAT || receipt.id !== input.requestId ||
        receipt.signer !== tx.author || receipt.logId !== ctx.logId || typeof ctx.logId !== 'string' ||
        receipt.requestDigest !== sha256('chronolog/http/request/v2:' + canonicalJson(request)) ||
        receipt.origin === null || receipt.origin !== httpRequestOrigin(request.url) ||
        !Number.isSafeInteger(receipt.fetchedAtMs) || receipt.fetchedAtMs < 0) return null;
    const observed = ['status', 'sha256', 'headers', 'base64', 'bodyRef', 'content'].filter(k => receipt[k] !== undefined);
    if (receipt.approval === 'denied') {
      if (!HTTP_REFUSALS.includes(receipt.error) || receipt.via !== undefined || observed.length > 0) return null;
    } else if (receipt.approval === 'once' || receipt.approval === 'origin') {
      if (receipt.via !== 'direct' && receipt.via !== 'tendriller-relay') return null;
      if (receipt.error !== undefined) {
        if (!HTTP_FETCH_ERRORS.includes(receipt.error) || observed.length > 0) return null;
      } else {
        if (!Number.isSafeInteger(receipt.status) || receipt.status < 100 || receipt.status > 599 ||
            !/^[a-f0-9]{64}$/u.test(receipt.sha256) ||
            (receipt.headers !== undefined && (!receipt.headers || typeof receipt.headers !== 'object' || Array.isArray(receipt.headers) ||
              Object.values(receipt.headers).some(v => typeof v !== 'string')))) return null;
        if (receipt.bodyRef !== undefined) {
          if (receipt.base64 !== undefined || !/^cas:sha256-[0-9a-f]{64}$/u.test(receipt.bodyRef) ||
              receipt.bodyRef !== 'cas:sha256-' + (receipt.content?.hash ?? receipt.content?.id)) return null;
        } else if (typeof receipt.base64 !== 'string' || receipt.base64.length > 5464 || receipt.content !== undefined) return null;
      }
    } else return null;
    return canonicalJson(receipt, { maxBytes: 16384, maxNodes: 65536, maxDepth: 32 });
  } catch { return null; }
}

function runOneQuantum(cur, proc, tx, ctx, opts) {
  const nowMs = Number(tx.authorTimestampMs || 0);
  const requestedFuel = Number.isSafeInteger(opts?.quantumFuel) && opts.quantumFuel > 0
    ? Math.min(opts.quantumFuel, proc.halt.maxFuel)
    : proc.halt.quantumFuel;
  const capabilities = proc.capabilities ?? {};
  const budget = capabilities.fuelBudget;
  const quantumFuel = budget === undefined ? requestedFuel : Math.min(requestedFuel, budget - Number(proc.fuelUsed));
  if (!(quantumFuel > 0)) return { ok: false, code: 'proc:fuel_budget' };
  const deliveries = proc.inbox.slice();
  const driveState = typeof ctx.topic === 'function' ? ctx.topic(cur.drive) : undefined;
  const context = driveState != null ? { drive: driveState } : {};
  const out = derive({
    fn: proc.descriptorRef,
    inputs: {
      quantum: {
        inspect: true,
        ...capabilities,
        entry: proc.entry,
        args: proc.args,
        ...(proc.wasi ? { wasi: true, argv: proc.argv, env: proc.env, cwd: proc.cwd, ...(proc.tty ? { tty: proc.tty } : {}), ...(proc.step === 0 && proc.initialStdin ? { stdin: proc.initialStdin } : {}) } : {}),
        fuelPolicy: proc.halt.fuelPolicy,
        maxFuel: proc.halt.maxFuel,
        quantumFuel,
        ...(proc.checkpointRoot !== null ? { checkpointRoot: proc.checkpointRoot } : {}),
        ...(deliveries.length > 0 ? { deliveries } : {}),
      },
      // The packages are inputs: a replay or a fork reads the same `/pkg` bytes.
      ...(proc.packages ? { packages: proc.packages } : {}),
      timeMs: nowMs,
      intentId: tx.opId,
    },
    context,
  });
  if (!out || out.rejected !== undefined) {
    return { ok: false, code: 'proc:' + String(out?.rejected ?? 'quantum_failed') };
  }
  if (typeof out.cumulativeFuelUsed !== 'string' || !/^[0-9]+$/.test(out.cumulativeFuelUsed) ||
      !Number.isSafeInteger(out.quantumFuelUsed) || out.quantumFuelUsed < 0) return { ok: false, code: 'proc:invalid_fuel' };
  const actual = BigInt(out.cumulativeFuelUsed);
  const accounted = BigInt(proc.fuelUsed) + BigInt(out.quantumFuelUsed);
  // Checkpoint rewind restores memory, not the process capability's fuel ledger.
  const fuelUsed = actual > accounted ? actual : accounted;
  if (budget !== undefined && fuelUsed > BigInt(budget)) return { ok: false, code: 'proc:fuel_budget' };
  const next = {
    ...proc,
    inbox: [],
    httpRequest: null,
    fuelUsed: fuelUsed.toString(),
    openFds: out.status === 'suspended' && Array.isArray(out.openFds) ? out.openFds : [],
    step: proc.step + 1,
    lastTimeMs: nowMs,
    ramRoot: typeof out.memoryRoot === 'string' ? out.memoryRoot : proc.ramRoot,
    stdout: typeof out.stdout === 'string' ? out.stdout : proc.stdout,
    stdoutDelta: typeof out.stdoutDelta === 'string' ? out.stdoutDelta : '',
    stderr: typeof out.stderr === 'string' ? out.stderr : proc.stderr,
    frame: out.frame !== undefined ? out.frame : (proc.frame ?? null),
    tty: withMode(proc.tty, out.tty),
  };
  const driveCommands = out.commands ?? [];
  // Check even trusted claim outputs and unrestricted processes before staging them.
  if (!Array.isArray(driveCommands) || !driveCommands.every(c => canStageDriveCommand(c, capabilities.vfsAllow))) {
    return { ok: false, code: 'proc:path_denied' };
  }
  if (out.writes && Object.keys(out.writes).some(topic => !capabilities.topicWrites?.includes(topic))) {
    return { ok: false, code: 'proc:topic_denied' };
  }

  if (out.status === 'suspended') {
    if (proc.halt.mode === 'runToCompletion' || proc.halt.onSuspend === 'abort') {
      return { ok: false, code: 'proc:halt_budget_exceeded' };
    }
    const http = out.httpRequest && out.waitReason === 'http:' + out.httpRequest.id;
    const waitReason = http || out.waitReason === 'stdin' || out.waitReason === 'input' ? out.waitReason : 'quantum';
    const wakeAtMs = http ? null : Number.isSafeInteger(out.waitTimeoutMs) && out.waitTimeoutMs > 0
      ? nowMs + out.waitTimeoutMs
      : (Number.isSafeInteger(opts?.wakeAtMs) ? opts.wakeAtMs : null);
    if (wakeAtMs !== null && !Number.isSafeInteger(wakeAtMs)) return { ok: false, code: 'proc:invalid_deadline' };
    next.status = waitReason === 'quantum' ? 'yielded' : 'waiting';
    next.httpRequest = http ? out.httpRequest : null;
    next.waitReason = waitReason;
    next.checkpointRoot = out.checkpointRoot;
    next.nextDeadlineMs = wakeAtMs;
    next.pendingContinuation = {
      stepId: tx.opId,
      incarnation: next.incarnation,
      checkpointRoot: next.checkpointRoot,
      reason: waitReason,
      wakeAtMs,
    };
    rememberStep(next, tx);
    next.stateRoot = computeProcRoot(next);
    return {
      ok: true,
      proc: next,
      driveCommands,
      event: { type: 'proc.suspended', payload: { pid: next.pid, status: next.status, waitReason, stepId: tx.opId, checkpointRoot: next.checkpointRoot, ramRoot: next.ramRoot } },
    };
  }

  next.status = 'exited';
  next.waitReason = null;
  next.exitCode = Number.isSafeInteger(out.exitCode) ? out.exitCode : 0;
  next.resultValue = out.value ?? null;
  next.pendingContinuation = null;
  next.nextDeadlineMs = null;
  if (next.lifecycle === 'ephemeral') {
    // Ephemeral processes drop checkpoints on exit to stay zero-bloat
    next.checkpointRoot = null;
    next.stepHistory = [];
  } else {
    // An exited step has no resumable checkpoint; do not pair its frame with an older one.
    next.stepHistory = [...(next.stepHistory ?? []).slice(1 - STEP_HISTORY_LIMIT), { ...stepRecord(next, tx), checkpointRoot: null }];
  }
  next.stateRoot = computeProcRoot(next);
  return {
    ok: true,
    proc: next,
    driveCommands,
    writes: out.writes,
    event: { type: 'proc.exited', payload: { pid: next.pid, exitCode: next.exitCode, value: next.resultValue, ramRoot: next.ramRoot } },
  };
}

export const procTreeComponent = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'step';
    const cur = normalizeState(state);
    const nowMs = Number(tx.authorTimestampMs || 0);

    if (action === 'spawn') {
      if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
      const pid = typeof input.pid === 'string' && input.pid.length > 0 ? input.pid : tx.opId.slice(0, 16);
      if (!PID_RE.test(pid)) return { ok: false, code: 'proc:invalid_pid' };
      if (cur.procs[pid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
      const descriptorRef = resolveDescriptor(ctx, input.descriptorRef);
      if (descriptorRef === null) return { ok: false, code: 'proc:no_descriptor' };

      const lifecycle = input.lifecycle === 'ephemeral' ? 'ephemeral' : 'resident';
      const halt = parseHalt(input.halt);
      const rawPerms = input.permissions && typeof input.permissions === 'object' ? input.permissions : {};
      const permissions = {
        compute: parseRule(rawPerms.compute, 'writers'),
        deliver: parseRule(rawPerms.deliver, 'owner'),
        signal: parseRule(rawPerms.signal, 'owner'),
        fork: parseRule(rawPerms.fork, 'owner'),
      };
      if (!permissions.compute || !permissions.deliver || !permissions.signal || !permissions.fork) {
        return { ok: false, code: 'proc:invalid_permissions' };
      }
      const parentPid = typeof input.parentPid === 'string' && input.parentPid.length > 0 ? input.parentPid : null;
      if (parentPid !== null && !Object.hasOwn(cur.procs, parentPid)) {
        return { ok: false, code: 'proc:unknown_parent' };
      }
      if (parentPid !== null && !checkPermission(cur.procs[parentPid].permissions.fork, cur.procs[parentPid], tx, ctx)) {
        return { ok: false, code: 'proc:fork_denied' };
      }
      const ceiling = parentPid === null ? attenuate({}, ctx.config?.capabilities) : cur.procs[parentPid].capabilities ?? {};
      const capabilities = ceiling && attenuate(ceiling, input.capabilities);
      if (!capabilities) return { ok: false, code: 'proc:invalid_capabilities' };
      if (capabilities.fuelBudget !== undefined) {
        halt.maxFuel = Math.min(halt.maxFuel, capabilities.fuelBudget);
        halt.quantumFuel = Math.min(halt.maxFuel, halt.quantumFuel);
        halt.fuelPolicy = 'lifetime';
      }

      for (const root of [input.initialCheckpointRoot, input.initialRamRoot]) {
        if (root !== undefined && root !== null && (typeof root !== 'string' || !CHECKPOINT_REF.test(root))) {
          return { ok: false, code: 'proc:invalid_initial_root' };
        }
      }
      if (input.initialStdout !== undefined && (typeof input.initialStdout !== 'string' || input.initialStdout.length > STEP_STDOUT_LIMIT)) {
        return { ok: false, code: 'proc:invalid_initial_stdout' };
      }
      const packages = parsePackages(input.packages);
      if (packages === undefined) return { ok: false, code: 'proc:invalid_packages' };
      const entry = typeof input.entry === 'string' && input.entry.length > 0 ? input.entry : '_start';
      const wasi = input.wasi === true || entry === '_start';
      let proc = {
        specFormat: PROC_SPEC_FORMAT,
        pid,
        parentPid,
        children: [],
        owner: principalOf(tx),
        ownerKey: String(tx.author),
        descriptorRef,
        programRef: typeof input.programRef === 'string' ? input.programRef : null,
        lifecycle,
        halt,
        capabilities,
        ...(packages !== null ? { packages } : {}),
        permissions,
        entry,
        wasi,
        args: Array.isArray(input.args) ? input.args : [],
        argv: Array.isArray(input.argv) ? input.argv.map(String) : [pid],
        env: input.env && typeof input.env === 'object' && !Array.isArray(input.env) ? input.env : {},
        cwd: typeof input.cwd === 'string' && input.cwd.startsWith('/') ? input.cwd : '/mnt',
        tty: parseTty(input.tty),
        initialStdin: typeof input.stdin === 'string' ? input.stdin : '',
        status: 'running',
        waitReason: null,
        httpRequest: null,
        fuelUsed: '0',
        openFds: [],
        incarnation: 1,
        step: 0,
        checkpointRoot: input.initialCheckpointRoot !== undefined ? input.initialCheckpointRoot : (typeof input.checkpointRoot === 'string' ? input.checkpointRoot : null),
        ramRoot: input.initialRamRoot !== undefined ? input.initialRamRoot : (typeof input.ramRoot === 'string' ? input.ramRoot : null),
        stepHistory: [],
        pendingContinuation: null,
        consumedSteps: {},
        inbox: [],
        stdout: typeof input.initialStdout === 'string' ? input.initialStdout : '',
        stdoutDelta: '',
        stderr: '',
        frame: input.initialFrame ?? null,
        resultValue: null,
        exitCode: null,
        lastSignal: null,
        nextDeadlineMs: null,
        vmgenid: sha256('vmgenid:' + pid + ':' + tx.opId),
        createdAtMs: nowMs,
        lastTimeMs: nowMs,
        stateRoot: null,
      };
      rememberStep(proc, tx);
      proc.stateRoot = computeProcRoot(proc);

      const events = [{ type: 'proc.spawned', payload: { pid, parentPid, lifecycle, haltMode: halt.mode } }];
      const runFirst = input.runFirstQuantum !== false;
      if (runFirst) {
        const ran = runOneQuantum(cur, proc, tx, ctx, input);
        if (!ran.ok) return ran;
        proc = ran.proc;
        events.push(ran.event);
        stageWrites(cur, ran, tx);
      }

      if (parentPid !== null) {
        const parent = cur.procs[parentPid];
        cur.procs[parentPid] = { ...parent, children: [...parent.children, pid] };
      }
      cur.procs[pid] = proc;
      cur.order.push(pid);
      while (cur.order.length > MAX_PROCS) {
        const oldest = cur.order.shift();
        if (oldest && cur.procs[oldest]?.status === 'exited') delete cur.procs[oldest];
      }
      return { ok: true, state: cur, events };
    }

    const pid = typeof input.pid === 'string' ? input.pid : '';
    const existing = Object.hasOwn(cur.procs, pid) ? cur.procs[pid] : null;
    if (!existing) return { ok: false, code: 'proc:unknown_pid' };

    if (action === 'step') {
      if (!checkPermission(existing.permissions.compute, existing, tx, ctx)) {
        return { ok: false, code: 'proc:compute_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      let proc = { ...existing, consumedSteps: { ...existing.consumedSteps } };
      if (proc.httpRequest) return { ok: false, code: 'proc:http_pending' };
      if (input.deadlineMs !== undefined) {
        if (!matchesFence(proc, input.fence)) return { ok: false, code: 'proc:continuation_fenced' };
        if (!Number.isSafeInteger(input.deadlineMs) || input.deadlineMs !== proc.nextDeadlineMs || nowMs < input.deadlineMs) {
          return { ok: false, code: 'proc:deadline_not_due' };
        }
        if (proc.waitReason === 'input') {
          proc.inbox = [...proc.inbox, { kind: 'timer', timestampMs: nowMs, deadlineMs: input.deadlineMs }];
        }
      } else if (proc.status === 'waiting' && proc.inbox.length === 0) {
        return { ok: false, code: 'proc:input_pending' };
      }
      if (input.fence && typeof input.fence === 'object') {
        const fence = input.fence;
        if (!matchesFence(proc, fence)) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
        proc.consumedSteps[fence.consumedStepId] = true;
        const keys = Object.keys(proc.consumedSteps);
        for (let i = 0; i < keys.length - MAX_REMEMBERED; i++) delete proc.consumedSteps[keys[i]];
      }
      const ran = runOneQuantum(cur, proc, tx, ctx, input);
      if (!ran.ok) return ran;
      cur.procs[pid] = ran.proc;
      stageWrites(cur, ran, tx);
      return { ok: true, state: cur, events: [ran.event] };
    }

    if (action === 'deliver') {
      const kind = input.kind === 'http' ? 'http' : input.kind === 'message' ? 'message' : 'stdin';
      // The deliver rule governs stdin and messages. An HTTP observation comes
      // only from the account that owns the process, whatever its role.
      if (kind === 'http' ? principalOf(tx) !== existing.owner : !checkPermission(existing.permissions.deliver, existing, tx, ctx)) {
        return { ok: false, code: kind === 'http' ? 'proc:http_owner_required' : 'proc:deliver_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      if (kind === 'http') {
        if (!matchesFence(existing, input.fence) || !existing.httpRequest ||
            input.requestId !== existing.httpRequest.id || input.step !== true) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
      } else {
        if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
        if (existing.inbox.length >= MAX_INBOX) return { ok: false, code: 'proc:inbox_full' };
      }
      const data = kind === 'http' ? receiptData(input, existing.httpRequest, tx, ctx) :
        typeof input.data === 'string' ? input.data : JSON.stringify(input.data ?? '');
      if (data === null) return { ok: false, code: 'proc:invalid_receipt' };
      let proc = {
        ...existing,
        inbox: [...existing.inbox, { kind, data, ...(kind === 'http' ? { requestId: input.requestId } : {}),
          author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }],
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.delivered', payload: { pid, kind, bytes: data.length } }];
      if (input.step === true) {
        if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
          return { ok: false, code: 'proc:compute_denied' };
        }
        const ran = runOneQuantum(cur, proc, tx, ctx, input);
        if (!ran.ok) return ran;
        proc = ran.proc;
        events.push(ran.event);
        stageWrites(cur, ran, tx);
      }
      cur.procs[pid] = proc;
      return { ok: true, state: cur, events };
    }

    if (action === 'resize') {
      if (!checkPermission(existing.permissions.deliver, existing, tx, ctx) && !checkPermission(existing.permissions.signal, existing, tx, ctx)) {
        return { ok: false, code: 'proc:resize_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      const nextTty = parseTty({ ...(existing.tty ?? {}), cols: input.cols, rows: input.rows });
      if (!nextTty) return { ok: false, code: 'proc:invalid_tty' };
      const sendSig = input.signal !== false;
      let proc = {
        ...existing,
        tty: nextTty,
        inbox: sendSig
          ? [{ kind: 'signal', signal: 'SIGWINCH', signo: SIGNAL_NUMBERS.SIGWINCH, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }, ...existing.inbox].slice(0, MAX_INBOX)
          : existing.inbox,
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.resized', payload: { pid, cols: nextTty.cols, rows: nextTty.rows } }];
      if (input.step === true) {
        if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
          return { ok: false, code: 'proc:compute_denied' };
        }
        const ran = runOneQuantum(cur, proc, tx, ctx, input);
        if (!ran.ok) return ran;
        proc = ran.proc;
        events.push(ran.event);
        stageWrites(cur, ran, tx);
      }
      cur.procs[pid] = proc;
      return { ok: true, state: cur, events };
    }

    if (action === 'signal') {
      if (!checkPermission(existing.permissions.signal, existing, tx, ctx)) {
        return { ok: false, code: 'proc:signal_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:already_terminated' };
      }
      const sig = typeof input.signal === 'string' && Object.hasOwn(SIGNAL_NUMBERS, input.signal) ? input.signal : 'SIGTERM';
      const signo = SIGNAL_NUMBERS[sig];
      if (sig === 'SIGKILL' || input.immediate === true) {
        const killed = {
          ...existing,
          status: 'killed',
          waitReason: null,
          httpRequest: null,
          openFds: [],
          lastSignal: sig,
          exitCode: 128 + signo,
          pendingContinuation: null,
          nextDeadlineMs: null,
          checkpointRoot: null,
          ...(existing.lifecycle === 'ephemeral' ? { stepHistory: [] } : {}),
          lastTimeMs: nowMs,
          step: existing.step + 1,
        };
        killed.stateRoot = computeProcRoot(killed);
        cur.procs[pid] = killed;
        return { ok: true, state: cur, events: [{ type: 'proc.killed', payload: { pid, signal: sig, exitCode: killed.exitCode } }] };
      }
      // Catchable interrupt: prepend to inbox and optionally wake & deliver in the exact same fact!
      if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      let proc = {
        ...existing,
        lastSignal: sig,
        inbox: [{ kind: 'signal', signal: sig, signo, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }, ...existing.inbox].slice(0, MAX_INBOX),
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.signaled', payload: { pid, signal: sig, signo } }];
      if (input.step === true) {
        if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
          return { ok: false, code: 'proc:compute_denied' };
        }
        const ran = runOneQuantum(cur, proc, tx, ctx, input);
        if (!ran.ok) return ran;
        proc = ran.proc;
        events.push(ran.event);
        stageWrites(cur, ran, tx);
      }
      cur.procs[pid] = proc;
      return { ok: true, state: cur, events };
    }

    if (action === 'fork') {
      if (!checkPermission(existing.permissions.fork, existing, tx, ctx)) {
        return { ok: false, code: 'proc:fork_denied' };
      }
      const historical = input.fromStep !== undefined || input.fromCheckpointRoot !== undefined;
      if (!historical && (existing.status === 'exited' || existing.status === 'killed')) {
        return { ok: false, code: 'proc:terminated' };
      }
      if ((input.fromStep !== undefined && (!Number.isSafeInteger(input.fromStep) || input.fromStep < 0)) ||
          (input.fromCheckpointRoot !== undefined && (typeof input.fromCheckpointRoot !== 'string' || !CHECKPOINT_REF.test(input.fromCheckpointRoot)))) {
        return { ok: false, code: 'proc:invalid_checkpoint_selector' };
      }
      let source = existing;
      if (historical) {
        const records = existing.stepHistory ?? [];
        let selected = null;
        for (let i = records.length - 1; i >= 0; i--) {
          const record = records[i];
          if (record.checkpointRoot !== null && (input.fromStep === undefined || input.fromStep === record.step) &&
              (input.fromCheckpointRoot === undefined || input.fromCheckpointRoot === record.checkpointRoot)) {
            selected = record;
            break;
          }
        }
        if (!selected && existing.status !== 'exited' && existing.status !== 'killed' && existing.checkpointRoot !== null &&
            (input.fromStep === undefined || input.fromStep === existing.step) &&
            (input.fromCheckpointRoot === undefined || input.fromCheckpointRoot === existing.checkpointRoot)) selected = existing;
        if (!selected) return { ok: false, code: 'proc:unknown_checkpoint' };
        if (selected.step !== existing.step || selected.checkpointRoot !== existing.checkpointRoot) {
          source = { ...existing, step: selected.step, checkpointRoot: selected.checkpointRoot, ramRoot: selected.ramRoot,
            frame: selected.frame, stdout: typeof selected.stdout === 'string' ? selected.stdout : '',
            status: 'yielded', waitReason: null, httpRequest: null, nextDeadlineMs: null,
            openFds: [], stdoutDelta: '', resultValue: null, exitCode: null, lastSignal: null };
        }
      }
      const childPid = typeof input.childPid === 'string' && PID_RE.test(input.childPid)
        ? input.childPid
        : `${pid}-${tx.opId.slice(0, 8)}`;
      if (cur.procs[childPid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
      const capabilities = attenuate(existing.capabilities ?? {}, input.capabilities);
      if (!capabilities || capabilities.fuelBudget <= Number(existing.fuelUsed ?? 0)) {
        return { ok: false, code: 'proc:invalid_capabilities' };
      }

      const child = {
        ...source,
        capabilities,
        pid: childPid,
        parentPid: pid,
        children: [],
        owner: principalOf(tx),
        ownerKey: String(tx.author),
        incarnation: existing.incarnation + 1,
        consumedSteps: {},
        inbox: [],
        vmgenid: sha256('vmgenid:fork:' + childPid + ':' + tx.opId),
        createdAtMs: nowMs,
        lastTimeMs: nowMs,
        stepHistory: [],
        pendingContinuation: source.checkpointRoot !== null ? {
          stepId: tx.opId,
          incarnation: existing.incarnation + 1,
          checkpointRoot: source.checkpointRoot,
          reason: source.waitReason ?? 'forked',
          wakeAtMs: source.nextDeadlineMs,
        } : null,
      };
      rememberStep(child, tx);
      child.stateRoot = computeProcRoot(child);
      cur.procs[pid] = { ...existing, children: [...existing.children, childPid] };
      cur.procs[childPid] = child;
      cur.order.push(childPid);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.forked', payload: { parentPid: pid, childPid, checkpointRoot: child.checkpointRoot, ramRoot: child.ramRoot } }],
      };
    }

    return { ok: false, code: 'proc:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeState(state);
    const q = req && typeof req === 'object' ? req : {};
    const kind = q.query ?? q.kind ?? 'list';
    if (kind === 'get') {
      return typeof q.pid === 'string' ? (cur.procs[q.pid] ?? null) : null;
    }
    if (kind === 'tree') {
      return Object.values(cur.procs).map(p => ({
        pid: p.pid,
        parentPid: p.parentPid,
        children: p.children,
        status: p.status,
        lifecycle: p.lifecycle,
        waitReason: p.waitReason,
        step: p.step,
        exitCode: p.exitCode,
        nextDeadlineMs: p.nextDeadlineMs,
        inboxLen: p.inbox.length,
        pendingContinuation: p.pendingContinuation,
        openFds: p.openFds ?? [],
        fuelUsed: p.fuelUsed ?? '0',
        maxFuel: Math.min(p.halt.maxFuel, p.capabilities?.fuelBudget ?? p.halt.maxFuel),
        capabilities: p.capabilities ?? {},
      }));
    }
    if (kind === 'describe') {
      return {
        format: 'chronolog-tool/v1',
        specFormat: PROC_SPEC_FORMAT,
        kind: 'wasm-proc-tree',
        profile: 'wasi-proc-v3',
        drive: cur.drive,
        processCount: Object.keys(cur.procs).length,
        capabilities: ['spawn', 'step', 'deliver', 'resize', 'signal', 'fork', 'vfs', 'tty', 'canvas-frame', 'await_http', 'timers'],
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
        supportsInterrupts: true,
        commands: {
          spawn: { description: 'Start an ephemeral or resident process with deterministic halt, tty & permission policies' },
          step: { description: 'Advance a suspended process by one bounded quantum (enforces permissions.compute)' },
          deliver: { description: 'Send stdin or message payload into a suspended process inbox (optional immediate step)' },
          resize: { description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH + step' },
          signal: { description: 'Send SIGKILL or enqueue a catchable interrupt (SIGINT/SIGTERM/SIGUSR1/SIGHUP/SIGWINCH)' },
          fork: { description: 'O(1) CoW fork a live process into a child PID sharing checkpointRoot and ramRoot' },
        },
      };
    }
    return {
      format: cur.format,
      drive: cur.drive,
      procs: cur.procs,
      order: cur.order,
    };
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'spawn', description: 'Start an ephemeral or resident process with halt & permission policies', input: anyObj },
        { name: 'step', description: 'Advance a suspended process by one bounded quantum', input: anyObj },
        { name: 'deliver', description: 'Deliver stdin or message event into a suspended process inbox', input: anyObj },
        { name: 'resize', description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH', input: anyObj },
        { name: 'signal', description: 'Deliver SIGKILL or catchable interrupt signal', input: anyObj },
        { name: 'fork', description: 'O(1) CoW fork a live process into a child PID', input: anyObj },
      ],
      queries: [
        { name: 'list', description: 'List all processes in the tree', input: anyObj },
        { name: 'get', description: 'Read one process by pid', input: anyObj },
        { name: 'tree', description: 'Read process hierarchy and lifecycle statuses', input: anyObj },
        { name: 'describe', description: 'Unified chronolog-tool/v1 descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procTreeComponent);
