import { canonicalJson, sha256 } from 'chronolog:crypto';
import { derive } from 'chronolog:derive';
import { componentProgram } from 'chronolog/reducer';
import { getOwn } from '../../../../canonical/src/own-key.ts';

/**
 * `chronolog/proc-tree` (`chronolog-proc-spec/v1`): Declarative Process Tree Reducer.
 *
 * Manages an entire tree of ephemeral and resident Wasm/WASI processes inside ONE topic
 * (no per-child authority `bindTopic` required!), with:
 * - Declarative `spawn` specifying `lifecycle` (`ephemeral` | `resident`), deterministic `halt`
 *   policy (`runToCompletion` | `quantum` with `quantumFuel`, `maxFuel`, `fuelPolicy`, `onSuspend`),
 *   and fine-grained per-process `permissions` (`compute`, `deliver`, `signal`, `fork`), each one
 *   of `owner`, `writers` (members and guests that may write), `members` (members only, never a
 *   guest), `admins`, `anyone` or `{ principals }`; the process owner or an administrator changes
 *   them on a running process (`setPermissions`), for its child processes too.
 * - Deterministic `deliver` inbox (`stdin` | `message`) driving incoming information into a
 *   suspended continuation (with optional immediate `step: true` in the same fact).
 * - A process's typed input is a stream: `lastInput` names the fact of the last input that reached
 *   it (a `stdin` or `message` delivery, an interrupt key). Typed input is an append and names
 *   nothing; a `deliver` naming `inputAfter` (that fact, or null for none) lands only right after
 *   it (`proc:input_moved` otherwise), for input whose meaning depends on the prompt it was typed
 *   at. A resize, a step, or any other process's write moves nothing it names.
 * - A step, non-HTTP delivery, signal or resize may name `expectedProcess` (the addressed PID's
 *   stateRoot and incarnation). Check it after permissions, before forwarding or stepping. A step's
 *   `fence` must hold as well.
 * - Catchable interrupts & hard kills via `signal` (`SIGINT`, `SIGTERM`, `SIGUSR1`, `SIGHUP`, `SIGKILL`); the
 *   interrupt keys' signals (`SIGINT`, `SIGQUIT`) follow the `deliver` rule as well, like typed input.
 * - Permissioned continuation stepping (`step`) with continuation fencing and 4 KiB Merkle-paged
 *   `ramRoot` + `checkpointRoot`; what a step writes is applied to its topics with it (`appliesOf`).
 * - O(1) CoW `fork` cloning a child PID sharing `checkpointRoot` & `ramRoot` with zero bytes copied.
 * - Optional `spawn` `packages` (name -> content ref): mounted read-only at `/pkg/<name>` over the
 *   descriptor's own, as for a one-shot run. They are part of the process (`stateRoot`) and of
 *   every step's inputs, and a fork keeps them.
 * - Child processes: a job compiled with `polls: 'io+fuel'` that spawns a package command with a
 *   stoppable build gets a process `<pid>.<child pid>` of its own (`command`), which runs in fuel
 *   slices like its parent. Its budget comes out of what the parent has left, its parent's
 *   `waitpid` waits for it, and its parent goes on in the fact where it ends. Input and signals
 *   sent to a job reach its foreground chain: the children it waits for.
 * - Pipes between processes (`pipes`): a child process's standard streams may be pipe ends. Each
 *   pipe holds up to 64 KiB and knows which processes hold its read and write ends. A read of an
 *   empty pipe, or a write to a full one, waits (`waitReason: 'pipe'`) while another process holds
 *   the other end, and the processes holding a pipe go on in the fact that changes it. A process
 *   that ends lets go of its ends: its readers then read end of file.
 */

export const PROC_TREE_FORMAT = 'chronolog-proc-tree/v1';
export const PROC_SPEC_FORMAT = 'chronolog-proc-spec/v1';
const MAX_PROCS = 256;
const MAX_INBOX = 128;
const MAX_REMEMBERED = 128;

/**
 * Remember a consumed continuation step. Each is numbered in the order it was consumed, and the
 * oldest beyond `max` are forgotten by that number (then by id), never by the order an object's
 * keys come in: a state kept in memory and the same state read back from storage list its keys
 * differently, and must forget the same steps.
 */
function rememberConsumedStep(steps, id, max) {
  let last = 0;
  for (const key of Object.keys(steps)) if (steps[key] > last) last = steps[key];
  steps[id] = last + 1;
  const keys = Object.keys(steps);
  if (keys.length <= max) return;
  keys.sort((a, b) => steps[a] - steps[b] || (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 0; i < keys.length - max; i++) delete steps[keys[i]];
}
const PID_RE = /^[A-Za-z0-9._-]{1,64}$/u;
/** The PID past the last one a job's tree gives (Linux's `PID_MAX_LIMIT`). */
const PID_MAX = 4194304;
/** Descriptors beyond its standard streams a process child can be passed. */
const MAX_PASSED_FDS = 16;
// Quanta one fact may run beyond its first: children started and parents woken by a child's end.
const MAX_CHAINED_QUANTA = 8;
const MAX_PIPES = 64;
const PIPE_ID_RE = /^[A-Za-z0-9._-]{1,64}:[0-9]{1,6}$/u;
const CAS_REF_RE = /^cas:sha256-[a-f0-9]{64}$/;
const PIPE_CAPACITY = 65536;
const SIGXCPU = 24;
const PERMISSION_KINDS = ['compute', 'deliver', 'signal', 'fork'];

// The signals a terminal's keys raise (^C, ^\): typed input the tty turns into a signal, so whoever
// may type into a process may send them, as the line discipline does for its own ISIG characters.
const TERMINAL_SIGNALS = new Set(['SIGINT', 'SIGQUIT']);

/** The process with `tx`'s input last in its stream (`lastInput`). */
const withInput = (proc, tx) => ({ ...proc, lastInput: tx.opId });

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

function normalizeState(state, tx) {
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
    driveOutput: tx && ofPart(state.driveOutput, tx) ? state.driveOutput : null,
    ...(tx && ofPart(state.staged, tx) ? { staged: state.staged } : {}),
    // Only a tree with pipes between processes keeps them.
    ...(state.pipes && typeof state.pipes === 'object' && Object.keys(state.pipes).length > 0 ? { pipes: { ...state.pipes } } : {}),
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
  if (raw === 'owner' || raw === 'writers' || raw === 'members' || raw === 'admins' || raw === 'anyone') return raw;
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
  // A member that may write: never a guest, whatever the log lets guests write
  if (rule === 'members') return tx.guest === undefined && ctx.can('writer', tx.author);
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

// A process in quanta may use 20,000 of the default ones. Who steps one without being asked bounds
// how often it does (docs/WASI_PROCESSES.md): each step is a fact with a checkpoint.
function parseHalt(raw) {
  const h = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const mode = h.mode === 'runToCompletion' ? 'runToCompletion' : 'quantum';
  const fuelPolicy = h.fuelPolicy === 'per-transition' ? 'per-transition' : 'lifetime';
  const maxFuel = Number.isSafeInteger(h.maxFuel) && h.maxFuel > 0 ? h.maxFuel : mode === 'quantum' ? 1_000_000_000 : 1_000_000;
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

// The end of `text`: its last `units` of UTF-16, from the start of a character.
function lastUnits(text, units) {
  if (text.length <= units) return text;
  const end = text.slice(text.length - units);
  return /^[\udc00-\udfff]/.test(end) ? end.slice(1) : end;
}

// A step as the history keeps it. Where `stdout` is only the end, the whole length is beside it.
function stepRecord(proc, tx) {
  const text = proc.stdout;
  const stdout = lastUnits(text, STEP_STDOUT_LIMIT);
  const bytes = proc.stdoutBytes ?? (stdout === text ? undefined : utf8Length(text));
  return { step: proc.step, stepId: tx.opId, checkpointRoot: proc.checkpointRoot,
    ramRoot: proc.ramRoot, frame: proc.frame, stdout, ...(bytes === undefined ? {} : { stdoutBytes: bytes }), timeMs: proc.lastTimeMs };
}

function rememberStep(proc, tx) {
  proc.stepHistory = [...proc.stepHistory.slice(1 - STEP_HISTORY_LIMIT), stepRecord(proc, tx)];
}

/** A drive write a process may stage: within its scope, `writeTree`'s files all below its path, a `move`'s both ends. */
function canStageDriveCommand(c, allowed) {
  const args = c?.arguments;
  const paths = c?.command === 'move' ? [args?.from, args?.to]
    : ['writeFile', 'writeTree', 'delete', 'mkdir'].includes(c?.command) ? [args?.path] : null;
  return paths !== null && paths.every(path => typeof path === 'string' &&
    path.startsWith('/') && !path.includes('\0') && !path.includes('\\') &&
    // A tree of files may go to the drive's root: anywhere on it, so only where all of it is allowed.
    (path === '/' ? c.command === 'writeTree' && (allowed === undefined || allowed.includes('/mnt'))
      : !path.slice(1).split('/').some(part => !part || part === '.' || part === '..' || part.length > 255) &&
        (allowed === undefined || allowed.some(prefix => '/mnt' + path === prefix || ('/mnt' + path).startsWith(prefix + '/')))));
}

// What processes wrote in this part of the operation, the files for the drive and the commands for
// other topics: the runs of one part add up, in order, and the next part starts with none.
const partOf = tx => ({ opId: tx.opId, part: tx.updateIndex ?? 0 });
const ofPart = (output, tx) => !!output && output.opId === tx.opId && output.part === (tx.updateIndex ?? 0);

function stageWrites(cur, ran, tx) {
  const topics = ran.proc.capabilities?.topicWrites;
  if (ran.driveCommands.length > 0) {
    cur.driveOutput = { ...partOf(tx), commands: [...(cur.driveOutput?.commands ?? []), ...ran.driveCommands], ...(topics ? { topics } : {}) };
  }
  if (ran.writes) {
    // A topic may have any name, `__proto__` too.
    const merged = new Map(Object.entries(cur.staged?.topics ?? {}));
    for (const [topic, list] of Object.entries(ran.writes)) merged.set(topic, [...(merged.get(topic) ?? []), ...list]);
    cur.staged = { ...partOf(tx), topics: Object.fromEntries(merged) };
  }
}

// The topics that take what processes wrote in this part: the drive, and each they sent commands.
// The fold runs their `applyFrom` right after the part (docs/PARALLEL_FOLDS.md), and one that
// refuses, or that the writer may not write to, refuses it. A program that runs processes with
// `procTreeComponent` returns them as its `applies`.
export function appliesOf(state, tx) {
  const topics = ofPart(state?.staged, tx) ? Object.keys(state.staged.topics).filter(t => state.staged.topics[t].length > 0) : [];
  return (ofPart(state?.driveOutput, tx) ? [state.drive, ...topics] : topics).sort();
}

// Whether a later part applies from this tree itself, which would apply what the fold applies again.
const appliesItself = tx => {
  const self = tx.updates?.[tx.updateIndex]?.topic;
  return self !== undefined && tx.updates.slice(tx.updateIndex + 1).some(u =>
    (u?.input?.command ?? u?.input?.action) === 'applyFrom' && (u.input.arguments ?? u.input).topic === self);
};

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
    httpRequest: p.httpRequest,
    capabilities: p.capabilities,
    ...(p.packages ? { packages: p.packages } : {}),
  }));
}

// The caller chooses whether it needs this exact process state. A plain key
// still appends, and inputAfter independently constrains the typed stream.
function checkExpectedProcess(proc, expected) {
  if (expected === undefined) return null;
  if (!expected || typeof expected !== 'object' || Array.isArray(expected) ||
      !Number.isSafeInteger(expected.incarnation) || expected.incarnation < 1 ||
      typeof expected.stateRoot !== 'string' || !/^[a-f0-9]{64}$/.test(expected.stateRoot)) {
    return { ok: false, code: 'proc:invalid_process_expectation' };
  }
  if (expected.incarnation !== proc.incarnation || expected.stateRoot !== proc.stateRoot) {
    return { ok: false, code: 'proc:state_moved' };
  }
  return null;
}

function matchesFence(proc, fence) {
  return proc.pendingContinuation && fence && typeof fence === 'object' &&
    fence.incarnation === proc.incarnation &&
    fence.expectedCheckpointRoot === proc.checkpointRoot &&
    fence.consumedStepId === proc.pendingContinuation.stepId &&
    !Object.hasOwn(proc.consumedSteps, fence.consumedStepId);
}

// Only the process owner releases its HTTP request: their own tab asks them,
// fetches, and records the decision and the observation in one receipt. The
// receipt is signed by the fact that delivers it and names that device as its
// `signer`. Administrators get no special standing here, so no device runs
// requests on behalf of other members.
export const HTTP_RECEIPT_FORMAT = 'chronolog-http-response/v2';
const HTTP_RECEIPT_KEYS = ['format', 'id', 'requestDigest', 'origin', 'approval', 'via', 'fetchedAtMs', 'signer', 'logId',
  'status', 'sha256', 'headers', 'base64', 'bodyRef', 'content', 'error', 'parts'];
// A refusal is the owner's `denied` or the gateway's `invalid` (a request it
// would not show); fetch errors follow an approval, `undeliverable` a response the process could not
// take in (its step was refused for good).
const HTTP_REFUSALS = ['denied', 'invalid'];
const HTTP_FETCH_ERRORS = ['blocked', 'network', 'timeout', 'redirect', 'too_large', 'rate_limited', 'uncertain', 'undeliverable'];

/** The lower-cased scheme and authority of an `https:` request URL, as the gateway shows it in its prompt. */
export function httpRequestOrigin(url) {
  const m = typeof url === 'string' ? /^https:\/\/([^/?#\\]+)/u.exec(url) : null;
  return m ? 'https://' + m[1].toLowerCase() : null;
}

const HTTP_ROUTES = ['direct', 'tendriller-relay'];
const isHeaders = headers => headers === undefined || (headers && typeof headers === 'object' && !Array.isArray(headers) &&
  Object.values(headers).every(v => typeof v === 'string'));
const isHttpStatus = status => Number.isSafeInteger(status) && status >= 100 && status <= 599;

// What was seen of one address of a request that names several (`also`): a response, with the length of
// its part of the body, or a fetch error. `deferred`: the answers before it filled the body, so ask again.
function isReceiptPart(part) {
  if (!part || typeof part !== 'object' || Array.isArray(part)) return false;
  if (part.error === 'deferred') return Object.keys(part).length === 1;
  if (!HTTP_ROUTES.includes(part.via)) return false;
  if (part.error !== undefined) return HTTP_FETCH_ERRORS.includes(part.error) && Object.keys(part).length === 2;
  return Object.keys(part).every(k => ['via', 'status', 'headers', 'length'].includes(k)) &&
    isHttpStatus(part.status) && isHeaders(part.headers) && Number.isSafeInteger(part.length) && part.length >= 0;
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
    const observed = ['status', 'sha256', 'headers', 'base64', 'bodyRef', 'content', 'parts'].filter(k => receipt[k] !== undefined);
    if (receipt.approval === 'denied') {
      if (!HTTP_REFUSALS.includes(receipt.error) || receipt.via !== undefined || observed.length > 0) return null;
    } else if (receipt.approval === 'once' || receipt.approval === 'origin') {
      if (receipt.error !== undefined) {
        if (!HTTP_ROUTES.includes(receipt.via) || !HTTP_FETCH_ERRORS.includes(receipt.error) || observed.length > 0) return null;
      } else {
        if (request.also !== undefined) {
          if (!Array.isArray(receipt.parts) || receipt.parts.length !== 1 + request.also.length || !receipt.parts.every(isReceiptPart) ||
              receipt.via !== undefined || receipt.status !== undefined || receipt.headers !== undefined) return null;
        } else if (receipt.parts !== undefined || !HTTP_ROUTES.includes(receipt.via) || !isHttpStatus(receipt.status) || !isHeaders(receipt.headers)) return null;
        if (!/^[a-f0-9]{64}$/u.test(receipt.sha256)) return null;
        if (receipt.bodyRef !== undefined) {
          if (receipt.base64 !== undefined || !/^cas:sha256-[0-9a-f]{64}$/u.test(receipt.bodyRef) ||
              receipt.bodyRef !== 'cas:sha256-' + (receipt.content?.hash ?? receipt.content?.id)) return null;
        } else if (typeof receipt.base64 !== 'string' || receipt.base64.length > 5464 || receipt.content !== undefined) return null;
      }
    } else return null;
    return canonicalJson(receipt, { maxBytes: 16384, maxNodes: 65536, maxDepth: 32 });
  } catch { return null; }
}

function ended(proc) {
  return proc.status === 'exited' || proc.status === 'killed';
}

function reservedFuel(proc) {
  return BigInt(proc.reserved ?? '0');
}

// The fuel a process may use over its life, or null when each step renews it (`per-transition`).
function lifetimeLimit(proc) {
  const budget = proc.capabilities?.fuelBudget;
  if (budget !== undefined) return BigInt(budget);
  return proc.halt.fuelPolicy === 'lifetime' && reservedFuel(proc) > 0n ? BigInt(proc.halt.maxFuel) : null;
}

// The UTF-8 length of `text`, a U+FFFD counted as `unknown` bytes. (By whole passes: a loop over the
// characters of a long text costs a step much of its fuel.)
function utf8Length(text, unknown = 3) {
  const wide = text.replace(/[^\u0080-\uffff]+/g, '');
  if (wide === '') return text.length;
  const wider = wide.replace(/[\x80-\u07ff]+/g, '');
  const pairs = wider.length - wider.replace(/[\ud800-\udbff][\udc00-\udfff]/g, '-').length;
  return text.length + wide.length + wider.length - 2 * pairs - (3 - unknown) * (wider.split('\ufffd').length - 1);
}

// The end of `text` that holds the last `bytes` of what it was read from, whole characters: a U+FFFD
// stands for one byte or more there.
function lastBytes(text, bytes) {
  if (bytes <= 0) return '';
  if (bytes >= utf8Length(text, 1)) return text;
  if (!/[\u0080-\uffff]/.test(text)) return text.slice(text.length - bytes);
  let at = text.length;
  while (at > 0 && bytes > 0) {
    at -= at > 1 && text.codePointAt(at - 2) > 0xffff ? 2 : 1;
    const c = text.codePointAt(at);
    bytes -= c < 0x80 || c === 0xfffd ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return text.slice(at);
}

// The whole length of a stream whose text is only the end of it (`stdoutBytes`, `stderrBytes`,
// `stdoutDeltaBytes`), or undefined: the text is all of it.
const wholeBytes = value => Number.isSafeInteger(value) && value > 0 ? value : undefined;

// What a step added to stderr. Of a stderr that holds only its end, as much of it as is there, told by
// the lengths in bytes. The length of a text that holds all is not known where bytes in it were no
// text (U+FFFD: one to three of them): it is taken so that nothing added is lost, and a few
// characters before it may come again. With `bytes`, their number, where the text is only the end.
function stderrDelta(proc, out) {
  if (typeof out.stderr !== 'string') return { text: '' };
  const before = proc.stderr;
  const had = wholeBytes(proc.stderrBytes), has = wholeBytes(out.stderrBytes);
  if (had === undefined && has === undefined) return { text: out.stderr.startsWith(before) ? out.stderr.slice(before.length) : '' };
  const bytes = (has ?? utf8Length(out.stderr, 3)) - (had ?? utf8Length(before, 1));
  const text = lastBytes(out.stderr, bytes);
  return has !== undefined && text === out.stderr ? { text, bytes } : { text };
}

// What a step added to stdout: its text and, where that is only the end, the whole length and the
// blob of the bytes.
function shownBy(out) {
  const shown = { text: typeof out.stdoutDelta === 'string' ? out.stdoutDelta : '' };
  const bytes = wholeBytes(out.stdoutDeltaBytes);
  return bytes !== undefined && typeof out.stdoutDeltaRef === 'string' && CAS_REF_RE.test(out.stdoutDeltaRef)
    ? { ...shown, bytes, ref: out.stdoutDeltaRef } : shown;
}

// `proc` showing `shown` after what it showed earlier in this fact. `stdoutDeltaRef` is the blob of
// the last step of the fact whose text was cut, `stdoutDeltaBytes` the length of all the fact showed.
function showing(proc, shown, tx) {
  const { stdoutDelta: text, stdoutDeltaBytes: bytes, stdoutDeltaRef: blob, ...rest } = proc;
  const before = proc.deltaOp === tx.opId ? { text, bytes, ref: blob } : { text: '' };
  const ref = shown.ref ?? before.ref;
  return { ...rest, stdoutDelta: before.text + shown.text, deltaOp: tx.opId,
    ...(ref === undefined ? {} : { stdoutDeltaRef: ref,
      stdoutDeltaBytes: (before.bytes ?? utf8Length(before.text)) + (shown.bytes ?? utf8Length(shown.text)) }) };
}

// `deliveries` with the last `units` of what children wrote there, counting 32 for each delivery (its
// JSON has more); all else stays.
function lastOutput(deliveries, units) {
  const kept = [];
  for (const d of deliveries.slice().reverse()) {
    if (d.kind !== 'output') { kept.push(d); continue; }
    units -= 32;
    if (units <= 0) continue;
    kept.push(d.data.length > units ? { ...d, data: lastUnits(d.data, units) } : d);
    units -= d.data.length;
  }
  return kept.reverse();
}

const outputBytes = deliveries => deliveries.reduce((n, d) => d.kind === 'output' ? n + utf8Length(d.data) : n, 0);

// The most a derivation's inputs hold (canonical JSON), and what of it input leaves free: by the time
// a step takes it, the process may hold as many pipes as there are (14 KB).
const REQUEST_LIMITS = { maxBytes: 65536, maxNodes: 8192, maxDepth: 32 };
const REQUEST_SPARE = 16384;
// The bytes of `value` there, or Infinity past what any of this could hold.
const jsonBytes = value => {
  try { return utf8Length(canonicalJson(value, { maxBytes: 1 << 21, maxNodes: 65536, maxDepth: 32 })); } catch { return Infinity; }
};
const fitsRequest = inputs => {
  try { canonicalJson(inputs, REQUEST_LIMITS); return true; } catch { return false; }
};

// The first part of what a child wrote that takes at most `bytes`, whole characters: all that does where
// each takes one byte, else at least half of it. Null when there is none.
function firstPart(d, bytes) {
  for (let units = Math.min(d.data.length, bytes - jsonBytes({ ...d, data: '' })); units > 0; units >>= 1) {
    const whole = /[\ud800-\udbff]$/.test(d.data.slice(0, units)) ? units - 1 : units;
    const part = { ...d, data: d.data.slice(0, whole) };
    if (whole > 0 && jsonBytes(part) <= bytes) return part;
  }
  return null;
}

// What a step takes of what waits for its process, in order, and what is left for the next one: as
// much as a derivation's inputs hold beside `inputs`. The receipt a process waits for goes first, since
// nothing else can come until it does. Children's output is taken in parts, all else whole: a step
// has room for any of it (`takesInput`).
function takeInbox(inputs, inbox) {
  const all = inbox.slice();
  if (all.length === 0 || fitsRequest(withDeliveries(inputs, all))) return { deliveries: all, left: [] };
  const deliveries = [];
  let free = REQUEST_LIMITS.maxBytes - jsonBytes(withDeliveries(inputs, [{}]));
  const rest = [...all.filter(d => d.kind === 'http'), ...all.filter(d => d.kind !== 'http')];
  while (rest.length > 0) {
    const d = rest[0];
    const bytes = jsonBytes(d) + 1;
    if (bytes > free) {
      const part = d.kind === 'output' ? firstPart(d, free - 1) : null;
      if (part !== null) {
        deliveries.push(part);
        rest[0] = { ...d, data: d.data.slice(part.data.length) };
      }
      break;
    }
    deliveries.push(d);
    free -= bytes;
    rest.shift();
  }
  return { deliveries, left: rest };
}

const withDeliveries = (inputs, deliveries) =>
  deliveries.length === 0 ? inputs : { ...inputs, quantum: { ...inputs.quantum, deliveries } };

// Whether the input that waits for a process and `d` fit one step of it together. What its children
// wrote does not count: it is taken in parts. A receipt goes first, in the step of the same fact.
function takesInput(cur, proc, d, tx) {
  const receipt = d.kind === 'http';
  if (!receipt && proc.inbox.length >= MAX_INBOX) return false;
  const waiting = receipt ? [d] : [...proc.inbox.filter(w => w.kind !== 'output'), d];
  return jsonBytes(withDeliveries(stepInputs(cur, proc, proc.halt.quantumFuel, tx), waiting)) <= REQUEST_LIMITS.maxBytes - (receipt ? 0 : REQUEST_SPARE);
}

// A process and the children it waits for, down to the one that runs: the foreground chain that
// terminal input and signals sent to a job reach.
function foreground(cur, proc) {
  const chain = [proc];
  let p = proc;
  for (let i = 0; i < 16 && p.status === 'waiting' && p.waitReason === 'child' && Number.isSafeInteger(p.waitPid); i++) {
    const child = cur.procs[p.pid + '.' + p.waitPid];
    if (!child || ended(child)) break;
    chain.push(child);
    p = child;
  }
  return chain;
}

// `inbox` with a signal before all else that waits. One that is pending already stays pending once, as
// on Linux.
const withSignal = (inbox, signal, tx, nowMs) => [
  { kind: 'signal', signal, signo: SIGNAL_NUMBERS[signal] ?? Number(signal.slice(3)), author: principalOf(tx), opId: tx.opId, timestampMs: nowMs },
  ...inbox.filter(d => d.kind !== 'signal' || d.signal !== signal)];

function queueSignal(proc, sig, tx, nowMs) {
  const next = {
    ...proc,
    lastSignal: sig,
    inbox: withSignal(proc.inbox, sig, tx, nowMs),
    lastTimeMs: nowMs,
  };
  next.stateRoot = computeProcRoot(next);
  return next;
}

function killProc(existing, sig, signo, nowMs) {
  const killed = {
    ...existing,
    status: 'killed',
    waitReason: null,
    waitPid: null,
    httpRequest: null,
    openFds: [],
    lastSignal: sig,
    signal: signo,
    exitCode: 128 + signo,
    pendingContinuation: null,
    nextDeadlineMs: null,
    checkpointRoot: null,
    ...(existing.lifecycle === 'ephemeral' ? { stepHistory: [] } : {}),
    lastTimeMs: nowMs,
    step: existing.step + 1,
  };
  killed.stateRoot = computeProcRoot(killed);
  return killed;
}

// Kill a process and the child processes below it; its parent, if it waits, learns how it ended.
function killGroup(cur, pid, sig, signo, tx, ctx, events, chain) {
  const nowMs = Number(tx.authorTimestampMs || 0);
  const changed = new Set();
  const kill = p => {
    cur.procs[p.pid] = killProc(p, sig, signo, nowMs);
    events.push({ type: 'proc.killed', payload: { pid: p.pid, signal: sig, exitCode: 128 + signo } });
    // It lets go of its pipe ends.
    for (const id of applyPipes(cur, cur.procs[p.pid], null)) changed.add(id);
    for (const c of p.children) {
      const child = cur.procs[c];
      if (child && child.command && !ended(child)) kill(child);
    }
  };
  kill(cur.procs[pid]);
  const woke = wakePipes(cur, [...changed].sort(), pid, tx, ctx, events, chain);
  if (!woke.ok) return woke;
  return reap(cur, cur.procs[pid], tx, ctx, events, chain);
}

// Run a quantum of a process the fact did not name (a child it started, a parent it woke) and
// what follows from it. A child that used its budget ends with SIGXCPU, as an inline child does.
function runChained(cur, proc, tx, ctx, events, chain) {
  if (chain.left <= 0) return { ok: true };
  chain.left--;
  return runAndSettle(cur, proc, tx, ctx, {}, events, chain);
}

// Run a quantum of a stored process and settle what follows from it in the same fact.
function runAndSettle(cur, proc, tx, ctx, opts, events, chain) {
  const ran = runOneQuantum(cur, proc, tx, ctx, opts);
  if (!ran.ok) {
    if (proc.command && (ran.code === 'proc:fuel_budget' || ran.code === 'proc:wasi:wasm_continuation_fuel_exhausted')) {
      return killGroup(cur, proc.pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
    }
    return ran;
  }
  cur.procs[proc.pid] = ran.proc;
  events.push(ran.event);
  stageWrites(cur, ran, tx);
  return afterQuantum(cur, ran, tx, ctx, events, chain);
}

// What a process's quantum leads to in the same fact: its output reaches its parent, terminal
// signals reach the chain that waits on it, the children it started run, and its end wakes the
// parent waiting for it.
function afterQuantum(cur, ran, tx, ctx, events, chain) {
  const self = ran.proc;
  const out = ran.out;
  // A step given up changed no pipe and started nothing.
  if (out.rewound === true) return { ok: true };
  const pipesChanged = applyPipes(cur, self, out);
  numberPids(cur, self, out);
  const nowMs = Number(tx.authorTimestampMs || 0);
  if (self.command && self.parentPid !== null && cur.procs[self.parentPid] && !ended(cur.procs[self.parentPid])) {
    const shown = shownBy(out);
    if (shown.text || ran.stderrDelta.text) forwardOutput(cur, self, shown, ran.stderrDelta, tx);
  }
  const signals = Array.isArray(out.ttySignals) ? out.ttySignals.filter(n => Number.isSafeInteger(n) && n > 0 && n < 65) : [];
  for (let p = self, i = 0; signals.length > 0 && p.command && p.parentPid !== null && i < 16; i++) {
    const parent = cur.procs[p.parentPid];
    if (!parent || ended(parent) || parent.waitReason !== 'child' || parent.waitPid !== p.guestPid) break;
    let next = parent;
    for (const signo of signals) next = queueSignal(next, signalName(signo), tx, nowMs);
    cur.procs[parent.pid] = next;
    p = next;
  }
  // Every child it started holds its pipe ends before any of them runs.
  const children = [];
  for (const spawn of Array.isArray(out.spawned) ? out.spawned : []) {
    const started = startChild(cur, cur.procs[self.pid], spawn, tx, ctx, events, chain);
    if (!started.ok) return started;
    if (started.pid !== undefined) children.push(started.pid);
  }
  for (const pid of children) {
    const child = cur.procs[pid];
    if (!child || ended(child) || child.step !== 0) continue;
    const ran = runChained(cur, child, tx, ctx, events, chain);
    if (!ran.ok) return ran;
  }
  const woke = wakePipes(cur, pipesChanged, self.pid, tx, ctx, events, chain);
  if (!woke.ok) return woke;
  if (ended(cur.procs[self.pid])) return reap(cur, cur.procs[self.pid], tx, ctx, events, chain);
  return { ok: true };
}

// A fork joins every pipe between processes its process holds an end of, at the same ends.
function holdPipesOf(cur, from, to) {
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    const add = list => list.includes(from) && !list.includes(to) ? [...list, to].sort() : list;
    cur.pipes[id] = { ...pipe, readers: add(pipe.readers), writers: add(pipe.writers) };
  }
}

// A process of a job's tree sees the PIDs the tree numbers: its own (1 for the job), its parent's
// (0 for the job) and the next one the tree gives, past every PID its processes have given.
function procIdsFor(cur, proc) {
  const leader = cur.procs[proc.group ?? proc.pid];
  const floor = leader?.nextGuestPid;
  if (proc.guestPid === undefined && floor === undefined) return null;
  const pid = proc.guestPid ?? 1;
  const ppid = proc.guestPid === undefined ? 0 : (cur.procs[proc.parentPid]?.guestPid ?? 1);
  return { pid, ppid, nextPid: Math.max(floor ?? 2, pid + 1) };
}

// The tree's next PID once a process's quantum has given some.
function numberPids(cur, self, out) {
  if (!Number.isSafeInteger(out.nextPid) || out.nextPid < 2 || out.nextPid > PID_MAX) return;
  const leaderPid = self.group ?? self.pid;
  const leader = cur.procs[leaderPid];
  if (!leader || (leader.nextGuestPid ?? 2) >= out.nextPid) return;
  cur.procs[leaderPid] = { ...leader, nextGuestPid: out.nextPid };
}

function signalName(signo) {
  return Object.keys(SIGNAL_NUMBERS).find(name => SIGNAL_NUMBERS[name] === signo) ?? 'SIG' + signo;
}

// A child's output joins its parent's streams: shown at once, and kept when the parent next runs.
function forwardOutput(cur, child, shown, err, tx) {
  const p = cur.procs[child.parentPid];
  const inbox = p.inbox.slice();
  let skipped = p.childBytesSkipped ?? 0;
  for (const [fd, { text: data, bytes }] of [[1, shown], [2, err]]) {
    if (!data) continue;
    if (bytes !== undefined) skipped += Math.max(0, bytes - utf8Length(data));
    const last = inbox.length > 0 ? inbox[inbox.length - 1] : null;
    if (last && last.kind === 'output' && last.fd === fd) inbox[inbox.length - 1] = { ...last, data: last.data + data };
    else inbox.push({ kind: 'output', fd, data });
  }
  // Its last 64 KiB wait, as a stream keeps no more: the process's state must not grow with what a
  // child prints. How much its streams lack is counted.
  const kept = lastOutput(inbox, REQUEST_LIMITS.maxBytes);
  if (kept.length !== inbox.length || kept.some((d, i) => d !== inbox[i])) skipped += outputBytes(inbox) - outputBytes(kept);
  const parent = { ...p, inbox: kept, ...(skipped > 0 ? { childBytesSkipped: skipped } : {}) };
  parent.stateRoot = computeProcRoot(parent);
  cur.procs[p.pid] = parent;
  // Every process above it that waits shows it too: a terminal follows the job it started.
  for (let c = child, i = 0; shown.text && c.parentPid !== null && i < 16; i++) {
    const a = cur.procs[c.parentPid];
    if (!a || ended(a)) break;
    cur.procs[a.pid] = showing(a, shown, tx);
    c = cur.procs[a.pid];
  }
}

// Start a child a quantum spawned as a process. Of a parent with a lifetime budget its budget is
// its package's when less than what the parent has left, else the rest; the parent sets it aside
// until the child ends and then pays what the child used. A parent whose budget each step renews
// (`per-transition`) sets nothing aside: each step of the child may use what one of its parent's
// may, and the child has a budget for its life only where its package has one.
function startChild(cur, parent, spawn, tx, ctx, events, chain) {
  if (!spawn || typeof spawn !== 'object' || !Number.isSafeInteger(spawn.pid) || spawn.pid < 2 ||
      typeof spawn.command !== 'string' || !PKG_NAME_RE.test(spawn.command) || !Array.isArray(spawn.argv) ||
      typeof spawn.cwd !== 'string' || !spawn.env || typeof spawn.env !== 'object' ||
      (spawn.maxFuel !== undefined && !(Number.isSafeInteger(spawn.maxFuel) && spawn.maxFuel > 0))) {
    return { ok: false, code: 'proc:invalid_spawn' };
  }
  // Its descriptors that are pipe ends (standard streams, or passed from 4 on): ends of pipes its parent holds.
  const stdio = spawn.stdio === undefined ? [] : spawn.stdio;
  if (!Array.isArray(stdio) || stdio.length > 3 + MAX_PASSED_FDS || !stdio.every((s, i) => s && typeof s === 'object' &&
      Number.isSafeInteger(s.fd) && ((s.fd >= 0 && s.fd <= 2) || (s.fd >= 4 && s.fd < 1024)) && stdio.findIndex(o => o.fd === s.fd) === i &&
      (s.end === 'read' || s.end === 'write') && typeof s.pipe === 'string' && cur.pipes?.[s.pipe] !== undefined &&
      (cur.pipes[s.pipe].readers.includes(parent.pid) || cur.pipes[s.pipe].writers.includes(parent.pid) || s.pipe.startsWith(parent.pid + ':')))) {
    return { ok: false, code: 'proc:invalid_spawn' };
  }
  const pid = parent.pid + '.' + spawn.pid;
  if (!PID_RE.test(pid)) return { ok: false, code: 'proc:invalid_pid' };
  if (cur.procs[pid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
  const nowMs = Number(tx.authorTimestampMs || 0);
  const limit = lifetimeLimit(parent) ?? (parent.halt.fuelPolicy === 'lifetime' ? BigInt(parent.halt.maxFuel) : null);
  const renews = limit === null;
  const left = renews ? null : limit - BigInt(parent.fuelUsed) - reservedFuel(parent);
  const own = spawn.maxFuel !== undefined && (left === null || BigInt(spawn.maxFuel) < left);
  // Its budget for its life; null when it has none.
  const budget = own ? BigInt(spawn.maxFuel) : left;
  const stepFuel = Math.max(1, Number(renews && (budget === null || budget > BigInt(parent.halt.maxFuel)) ? parent.halt.maxFuel : budget));
  let child = {
    specFormat: PROC_SPEC_FORMAT,
    pid,
    parentPid: parent.pid,
    children: [],
    owner: parent.owner,
    ownerKey: parent.ownerKey,
    descriptorRef: parent.descriptorRef,
    programRef: null,
    command: spawn.command,
    guestPid: spawn.pid,
    group: parent.group ?? parent.pid,
    // Whether its parent goes on when it used its budget: not when the two shared it.
    ownBudget: own || renews,
    // What the parent sets aside for it: nothing when the parent's budget renews each step.
    reservation: renews || budget === null || budget <= 0n ? '0' : budget.toString(),
    reserved: '0',
    lifecycle: parent.lifecycle,
    halt: { mode: 'quantum', fuelPolicy: renews ? 'per-transition' : 'lifetime', maxFuel: stepFuel,
      quantumFuel: Math.min(parent.halt.quantumFuel, stepFuel), onSuspend: 'checkpoint' },
    capabilities: { ...(parent.capabilities ?? {}), ...(budget === null ? {} : { fuelBudget: Math.max(0, Number(budget)) }) },
    ...(parent.packages ? { packages: parent.packages } : {}),
    permissions: parent.permissions,
    entry: '_start',
    wasi: true,
    args: [],
    argv: spawn.argv.map(String),
    env: Object.fromEntries(Object.entries(spawn.env).map(([k, v]) => [k, String(v)])),
    cwd: spawn.cwd.startsWith('/') ? spawn.cwd : '/mnt',
    tty: parent.tty,
    initialStdin: '',
    ...(stdio.length > 0 ? { stdio: stdio.map(s => ({ fd: s.fd, pipe: s.pipe, end: s.end })) } : {}),
    status: 'running',
    waitReason: null,
    waitPid: null,
    httpRequest: null,
    fuelUsed: '0',
    openFds: [],
    incarnation: 1,
    step: 0,
    checkpointRoot: null,
    ramRoot: null,
    stepHistory: [],
    pendingContinuation: null,
    consumedSteps: {},
    inbox: [],
    stdout: '',
    stdoutDelta: '',
    stderr: '',
    frame: null,
    resultValue: null,
    exitCode: null,
    signal: null,
    lastSignal: null,
    nextDeadlineMs: null,
    vmgenid: sha256('vmgenid:' + pid + ':' + tx.opId),
    createdAtMs: nowMs,
    lastTimeMs: nowMs,
    /** @type {string | null} */
    stateRoot: null,
  };
  rememberStep(child, tx);
  child.stateRoot = computeProcRoot(child);
  cur.procs[parent.pid] = { ...parent, children: [...parent.children, pid],
    reserved: (reservedFuel(parent) + BigInt(child.reservation)).toString() };
  cur.procs[pid] = child;
  cur.order.push(pid);
  for (const s of stdio) {
    const pipe = cur.pipes[s.pipe];
    const list = s.end === 'read' ? pipe.readers : pipe.writers;
    if (!list.includes(pid)) putPipe(cur, s.pipe, { ...pipe, [s.end === 'read' ? 'readers' : 'writers']: [...list, pid].sort() });
  }
  events.push({ type: 'proc.spawned', payload: { pid, parentPid: parent.pid, lifecycle: child.lifecycle, haltMode: 'quantum', command: spawn.command } });
  // Nothing left for it: it ends before it starts, as a program over its budget does.
  if (budget !== null && budget <= 0n) return killGroup(cur, pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
  return { ok: true, pid };
}

// A child process ended: its parent learns how (a wait status, as `waitpid` reports it), gets
// back what it set aside and pays what the child used. A child that used a budget it shared with
// its parent leaves the parent none: the parent ends with it. A parent waiting for it goes on.
function reap(cur, child, tx, ctx, events, chain) {
  if (!child.command || child.parentPid === null) return { ok: true };
  const parent = cur.procs[child.parentPid];
  if (!parent || ended(parent)) return { ok: true };
  const nowMs = Number(tx.authorTimestampMs || 0);
  const signo = Number.isSafeInteger(child.signal) && child.signal > 0 ? child.signal : 0;
  const status = signo > 0 ? signo & 0x7f : ((child.exitCode ?? 0) & 255) << 8;
  let next = {
    ...parent,
    inbox: [...parent.inbox, { kind: 'child', pid: child.guestPid, status, opId: tx.opId, timestampMs: nowMs }],
    reserved: (reservedFuel(parent) - BigInt(child.reservation ?? '0')).toString(),
    fuelUsed: (BigInt(parent.fuelUsed) + BigInt(child.fuelUsed)).toString(),
    lastTimeMs: nowMs,
  };
  next.stateRoot = computeProcRoot(next);
  cur.procs[parent.pid] = next;
  if (signo === SIGXCPU && !child.ownBudget) return killGroup(cur, parent.pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
  if (next.status === 'waiting' && next.waitReason === 'child' && next.waitPid === child.guestPid) {
    return runChained(cur, next, tx, ctx, events, chain);
  }
  return { ok: true };
}

// Store a process changed by an action, and with `step: true` run its quantum in the same fact.
function stepIf(cur, proc, input, tx, ctx, events) {
  if (input.step === true) {
    if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
      return { ok: false, code: 'proc:compute_denied' };
    }
    cur.procs[proc.pid] = proc;
    const ran = runAndSettle(cur, proc, tx, ctx, input, events, { left: MAX_CHAINED_QUANTA });
    if (!ran.ok) return ran;
    return { ok: true, state: cur, events };
  }
  cur.procs[proc.pid] = proc;
  return { ok: true, state: cur, events };
}

// Terminal input or a message for a job, delivered to the child process in its foreground.
function deliverTo(cur, target, kind, input, tx, ctx, nowMs) {
  if (target.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
  const data = typeof input.data === 'string' ? input.data : JSON.stringify(input.data ?? '');
  const delivery = { kind, data, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs };
  if (!takesInput(cur, target, delivery, tx)) return { ok: false, code: 'proc:inbox_full' };
  const proc = {
    ...target,
    inbox: [...target.inbox, delivery],
    lastTimeMs: nowMs,
  };
  proc.stateRoot = computeProcRoot(proc);
  return stepIf(cur, proc, input, tx, ctx, [{ type: 'proc.delivered', payload: { pid: target.pid, kind, bytes: data.length } }]);
}

// The pipes between processes `pid` holds an end of, as its next step sees them.
function pipesFor(cur, pid) {
  const list = [];
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    if (!pipe.readers.includes(pid) && !pipe.writers.includes(pid)) continue;
    list.push({ id, dataRef: pipe.data, readersElsewhere: pipe.readers.some(p => p !== pid), writersElsewhere: pipe.writers.some(p => p !== pid) });
  }
  return list;
}

// Store a pipe's next state: gone once no process holds an end of it (unless `keep`: a child
// started in this step is about to).
function putPipe(cur, id, pipe, keep = false) {
  const pipes = { ...(cur.pipes ?? {}) };
  if (!keep && pipe.readers.length === 0 && pipe.writers.length === 0) delete pipes[id];
  else pipes[id] = pipe;
  if (Object.keys(pipes).length > 0) cur.pipes = pipes;
  else delete cur.pipes;
}

// What a step of `proc` left of its pipes: their bytes, and the ends it still holds (none once it
// ended). The ids of the pipes whose bytes or holders changed.
function applyPipes(cur, proc, out) {
  const reported = Array.isArray(out?.pipes) ? out.pipes : [];
  const done = ended(proc);
  const seen = new Set();
  const changed = [];
  // The pipes children it started in this step get ends of.
  const passed = new Set((Array.isArray(out?.spawned) ? out.spawned : [])
    .flatMap(sp => Array.isArray(sp?.stdio) ? sp.stdio.map(st => st?.pipe) : []));
  const update = (id, data, bytes, read, write) => {
    const before = cur.pipes?.[id] ?? { data: null, bytes: 0, readers: [], writers: [] };
    const without = list => list.filter(p => p !== proc.pid);
    const next = {
      data,
      bytes,
      readers: read && !done ? [...without(before.readers), proc.pid].sort() : without(before.readers),
      writers: write && !done ? [...without(before.writers), proc.pid].sort() : without(before.writers),
    };
    if (canonicalJson(next) === canonicalJson(before) && cur.pipes?.[id] !== undefined) return;
    putPipe(cur, id, next, passed.has(id));
    changed.push(id);
  };
  for (const p of reported) {
    if (!p || typeof p !== 'object' || typeof p.id !== 'string' || !PIPE_ID_RE.test(p.id) || seen.has(p.id) ||
        !(p.dataRef === null || (typeof p.dataRef === 'string' && CAS_REF_RE.test(p.dataRef))) ||
        !Number.isSafeInteger(p.bytes) || p.bytes < 0 || p.bytes > PIPE_CAPACITY || (p.bytes === 0) !== (p.dataRef === null)) continue;
    // A process names only the pipes it holds, or new ones in its own scope.
    const held = cur.pipes?.[p.id] !== undefined && (cur.pipes[p.id].readers.includes(proc.pid) || cur.pipes[p.id].writers.includes(proc.pid));
    if (!held && !p.id.startsWith(proc.pid + ':')) continue;
    if (!held && Object.keys(cur.pipes ?? {}).length >= MAX_PIPES) continue;
    seen.add(p.id);
    update(p.id, p.dataRef, p.bytes, p.read === true, p.write === true);
  }
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    if (!seen.has(id) && (pipe.readers.includes(proc.pid) || pipe.writers.includes(proc.pid))) update(id, pipe.data, pipe.bytes, false, false);
  }
  return changed;
}

// The processes holding a changed pipe that wait on one go on, in the same fact; past the chain's
// limit they are left ready to step.
function wakePipes(cur, changed, except, tx, ctx, events, chain) {
  const holders = new Set();
  for (const id of changed) {
    const pipe = cur.pipes?.[id];
    if (pipe) for (const pid of [...pipe.readers, ...pipe.writers]) if (pid !== except) holders.add(pid);
  }
  for (const pid of [...holders].sort()) {
    const proc = cur.procs[pid];
    if (!proc || proc.status !== 'waiting' || proc.waitReason !== 'pipe') continue;
    if (chain.left <= 0) {
      const ready = { ...proc, status: 'yielded', waitReason: 'quantum' };
      ready.stateRoot = computeProcRoot(ready);
      cur.procs[pid] = ready;
      continue;
    }
    const ran = runChained(cur, proc, tx, ctx, events, chain);
    if (!ran.ok) return ran;
  }
  return { ok: true };
}

// The inputs of a process's next step, without what waits in its inbox.
function stepInputs(cur, proc, quantumFuel, tx) {
  const { capabilities } = proc;
  const pipes = pipesFor(cur, proc.pid);
  const procIds = procIdsFor(cur, proc);
  return {
    quantum: {
      inspect: true,
      ...capabilities,
      // The drive takes its files alone, and a process tree nothing of its own processes.
      ...(capabilities.topicWrites ? { topicWrites: capabilities.topicWrites.filter(t => t !== cur.drive && t !== tx.updates?.[tx.updateIndex]?.topic) } : {}),
      entry: proc.entry,
      args: proc.args,
      ...(proc.command ? { command: proc.command } : {}),
      ...(proc.wasi ? { wasi: true, argv: proc.argv, env: proc.env, cwd: proc.cwd, ...(proc.tty ? { tty: proc.tty } : {}), ...(proc.checkpointRoot === null && proc.initialStdin ? { stdin: proc.initialStdin } : {}) } : {}),
      // What names the pipes it shares with its children, the pipes it holds, and a new child's pipe streams.
      ...(proc.wasi ? { pipeScope: proc.pid } : {}),
      ...(pipes.length > 0 ? { pipes } : {}),
      // Its PID and its parent's as the job's tree numbers them, and the next PID the tree gives.
      ...(procIds !== null ? { procIds } : {}),
      ...(proc.checkpointRoot === null && Array.isArray(proc.stdio) && proc.stdio.length > 0 ? { stdio: proc.stdio } : {}),
      fuelPolicy: proc.halt.fuelPolicy,
      maxFuel: proc.halt.maxFuel,
      quantumFuel,
      ...(proc.checkpointRoot !== null ? { checkpointRoot: proc.checkpointRoot } : {}),
      // What the process it is a fork of had written and not sent yet, that one sends.
      ...(proc.forked ? { forked: true } : {}),
      // And one that was forked keeps what its files in /src were then.
      ...(proc.forks ? { forks: proc.forks } : {}),
    },
    // The packages are inputs: a replay or a fork reads the same `/pkg` bytes.
    ...(proc.packages ? { packages: proc.packages } : {}),
    timeMs: Number(tx.authorTimestampMs || 0),
    intentId: tx.opId,
  };
}

function runOneQuantum(cur, proc, tx, ctx, opts) {
  const nowMs = Number(tx.authorTimestampMs || 0);
  const requestedFuel = Number.isSafeInteger(opts?.quantumFuel) && opts.quantumFuel > 0
    ? Math.min(opts.quantumFuel, proc.halt.maxFuel)
    : proc.halt.quantumFuel;
  const { capabilities } = proc;
  const budget = capabilities.fuelBudget;
  // Fuel set aside for running child processes is not this process's to use.
  const limit = lifetimeLimit(proc);
  const quantumFuel = limit === null ? requestedFuel : Math.min(requestedFuel, Number(limit - BigInt(proc.fuelUsed) - reservedFuel(proc)));
  if (!(quantumFuel > 0)) return { ok: false, code: 'proc:fuel_budget' };
  const driveState = typeof ctx.topic === 'function' ? ctx.topic(cur.drive) : undefined;
  const context = driveState != null ? { drive: driveState } : {};
  const inputs = stepInputs(cur, proc, quantumFuel, tx);
  const { deliveries, left } = takeInbox(inputs, proc.inbox);
  const out = derive({ fn: proc.descriptorRef, inputs: withDeliveries(inputs, deliveries), context });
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
  const { stdoutBytes, stderrBytes, forked, forks, ...kept } = proc;
  // A step given up leaves both streams as they were.
  const wholeStdout = typeof out.stdout === 'string' && out.rewound !== true ? wholeBytes(out.stdoutBytes) : stdoutBytes;
  const wholeStderr = typeof out.stderr === 'string' && out.rewound !== true ? wholeBytes(out.stderrBytes) : stderrBytes;
  const next = {
    // What a terminal shows of this fact: also what processes before it in the fact showed here.
    ...showing(kept, shownBy(out), tx),
    inbox: left,
    httpRequest: null,
    fuelUsed: fuelUsed.toString(),
    openFds: out.status === 'suspended' && Array.isArray(out.openFds) ? out.openFds : [],
    step: proc.step + 1,
    lastTimeMs: nowMs,
    ramRoot: typeof out.memoryRoot === 'string' ? out.memoryRoot : proc.ramRoot,
    stdout: typeof out.stdout === 'string' ? out.stdout : proc.stdout,
    stderr: typeof out.stderr === 'string' ? out.stderr : proc.stderr,
    // Of a stream too long for a step's output the text is its end, and this the whole length.
    ...(wholeStdout === undefined ? {} : { stdoutBytes: wholeStdout }),
    ...(wholeStderr === undefined ? {} : { stderrBytes: wholeStderr }),
    ...(forked && out.rewound === true ? { forked } : {}),
    ...(forks && out.rewound === true ? { forks } : {}),
    frame: out.frame !== undefined ? out.frame : proc.frame,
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
    // A child inside the step would have waited on a pipe between processes: the step was given
    // up, and the process waits as it was before it, its input kept, until the pipe changes.
    if (out.rewound === true) {
      if (out.waitReason !== 'pipe' || (out.checkpointRoot ?? null) !== proc.checkpointRoot) return { ok: false, code: 'proc:invalid_rewind' };
      Object.assign(next, { inbox: proc.inbox, openFds: proc.openFds, ramRoot: proc.ramRoot, stdout: proc.stdout, stderr: proc.stderr,
        frame: proc.frame, tty: proc.tty });
    }
    const http = out.httpRequest && out.waitReason === 'http:' + out.httpRequest.id;
    const waitReason = http || out.waitReason === 'stdin' || out.waitReason === 'input' || out.waitReason === 'pipe' ||
      (out.waitReason === 'child' && Number.isSafeInteger(out.waitPid)) ? out.waitReason : 'quantum';
    const wakeAtMs = http ? null : Number.isSafeInteger(out.waitTimeoutMs) && out.waitTimeoutMs > 0
      ? nowMs + out.waitTimeoutMs
      : (Number.isSafeInteger(opts?.wakeAtMs) ? opts.wakeAtMs : null);
    if (wakeAtMs !== null && !Number.isSafeInteger(wakeAtMs)) return { ok: false, code: 'proc:invalid_deadline' };
    next.status = waitReason === 'quantum' ? 'yielded' : 'waiting';
    next.httpRequest = http ? out.httpRequest : null;
    next.waitReason = waitReason;
    next.waitPid = waitReason === 'child' ? out.waitPid : null;
    next.checkpointRoot = out.rewound === true ? proc.checkpointRoot : out.checkpointRoot;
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
      out,
      stderrDelta: stderrDelta(proc, out),
      driveCommands,
      writes: out.writes,
      event: { type: 'proc.suspended', payload: { pid: next.pid, status: next.status, waitReason, stepId: tx.opId, checkpointRoot: next.checkpointRoot, ramRoot: next.ramRoot } },
    };
  }

  next.status = 'exited';
  next.inbox = [];
  next.waitReason = null;
  next.waitPid = null;
  next.exitCode = Number.isSafeInteger(out.exitCode) ? out.exitCode : 0;
  // Ended by a signal's default action (WIFSIGNALED), with `exitCode` 128 + it.
  next.signal = Number.isSafeInteger(out.signal) ? out.signal : null;
  next.resultValue = out.value ?? null;
  next.pendingContinuation = null;
  next.nextDeadlineMs = null;
  if (next.lifecycle === 'ephemeral') {
    // Ephemeral processes drop checkpoints on exit to stay zero-bloat
    next.checkpointRoot = null;
    next.stepHistory = [];
  } else {
    // An exited step has no resumable checkpoint; do not pair its frame with an older one.
    next.stepHistory = [...next.stepHistory.slice(1 - STEP_HISTORY_LIMIT), { ...stepRecord(next, tx), checkpointRoot: null }];
  }
  next.stateRoot = computeProcRoot(next);
  return {
    ok: true,
    proc: next,
    out,
    stderrDelta: stderrDelta(proc, out),
    driveCommands,
    writes: out.writes,
    event: { type: 'proc.exited', payload: { pid: next.pid, exitCode: next.exitCode, value: next.resultValue, ramRoot: next.ramRoot } },
  };
}

export const procTreeComponent = {
  reduce(state, tx, ctx) {
    const out = procTreeComponent.run(state, tx, ctx);
    const applies = out.ok === true ? appliesOf(out.state, tx) : [];
    return applies.length > 0 ? { ...out, applies } : out;
  },

  run(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'step';
    if (appliesItself(tx)) return { ok: false, code: 'proc:applies_itself' };
    const cur = normalizeState(state, tx);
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
      const ceiling = parentPid === null ? attenuate({}, ctx.config?.capabilities) : cur.procs[parentPid].capabilities;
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
        /** @type {string | null} */
        stateRoot: null,
      };
      rememberStep(proc, tx);
      proc.stateRoot = computeProcRoot(proc);

      /** @type {({ type: string, payload: Record<string, unknown> } | undefined)[]} */
      const events = [{ type: 'proc.spawned', payload: { pid, parentPid, lifecycle, haltMode: halt.mode } }];
      const runFirst = input.runFirstQuantum !== false;
      /** @type {ReturnType<typeof runOneQuantum> | null} */
      let ran = null;
      if (runFirst) {
        ran = runOneQuantum(cur, proc, tx, ctx, input);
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
      if (ran !== null) {
        const after = afterQuantum(cur, ran, tx, ctx, events, { left: MAX_CHAINED_QUANTA });
        if (!after.ok) return after;
      }
      while (cur.order.length > MAX_PROCS) {
        const oldest = cur.order.shift();
        if (oldest && cur.procs[oldest]?.status === 'exited') delete cur.procs[oldest];
      }
      return { ok: true, state: cur, events };
    }

    const pid = typeof input.pid === 'string' ? input.pid : '';
    const existing = Object.hasOwn(cur.procs, pid) ? cur.procs[pid] : null;
    if (!existing) return { ok: false, code: 'proc:unknown_pid' };

    if (action === 'setPermissions') {
      // The owner or an administrator, on a process that has not ended; its child processes follow
      if (!checkPermission('owner', existing, tx, ctx)) {
        return { ok: false, code: 'proc:permissions_denied' };
      }
      if (ended(existing)) return { ok: false, code: 'proc:terminated' };
      const raw = input.permissions && typeof input.permissions === 'object' && !Array.isArray(input.permissions) ? input.permissions : null;
      if (raw === null || Object.keys(raw).some(k => !PERMISSION_KINDS.includes(k))) return { ok: false, code: 'proc:invalid_permissions' };
      const permissions = { ...existing.permissions };
      for (const k of Object.keys(raw)) {
        const rule = parseRule(raw[k], null);
        if (!rule) return { ok: false, code: 'proc:invalid_permissions' };
        permissions[k] = rule;
      }
      const events = [];
      const apply = p => {
        cur.procs[p.pid] = { ...p, permissions };
        events.push({ type: 'proc.permissions', payload: { pid: p.pid, permissions } });
        for (const c of p.children) if (cur.procs[c] && cur.procs[c].command && !ended(cur.procs[c])) apply(cur.procs[c]);
      };
      apply(existing);
      return { ok: true, state: cur, events };
    }

    if (action === 'step') {
      if (!checkPermission(existing.permissions.compute, existing, tx, ctx)) {
        return { ok: false, code: 'proc:compute_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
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
        rememberConsumedStep(proc.consumedSteps, fence.consumedStepId, MAX_REMEMBERED);
      }
      const events = [];
      cur.procs[pid] = proc;
      const ran = runAndSettle(cur, proc, tx, ctx, input, events, { left: MAX_CHAINED_QUANTA });
      if (!ran.ok) return ran;
      return { ok: true, state: cur, events };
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
      if (kind !== 'http' && input.inputAfter !== undefined) {
        if (input.inputAfter !== null && typeof input.inputAfter !== 'string') return { ok: false, code: 'proc:invalid_input_position' };
        // Right after the input its author saw last, or not at all
        if (input.inputAfter !== (existing.lastInput ?? null)) return { ok: false, code: 'proc:input_moved' };
      }
      // Input to a job reaches the process in its foreground: the child it waits for, if any.
      if (kind !== 'http') {
        const refused = checkExpectedProcess(existing, input.expectedProcess);
        if (refused) return refused;
        const target = foreground(cur, existing).at(-1);
        if (target !== existing) {
          cur.procs[pid] = withInput(existing, tx);
          return deliverTo(cur, target, kind, input, tx, ctx, nowMs);
        }
      }
      if (kind === 'http') {
        if (!matchesFence(existing, input.fence) || !existing.httpRequest ||
            input.requestId !== existing.httpRequest.id || input.step !== true) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
      } else {
        if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      }
      const data = kind === 'http' ? receiptData(input, existing.httpRequest, tx, ctx) :
        typeof input.data === 'string' ? input.data : JSON.stringify(input.data ?? '');
      if (data === null) return { ok: false, code: 'proc:invalid_receipt' };
      const delivery = { kind, data, ...(kind === 'http' ? { requestId: input.requestId } : {}),
        author: principalOf(tx), opId: tx.opId, timestampMs: nowMs };
      if (!takesInput(cur, existing, delivery, tx)) return { ok: false, code: 'proc:inbox_full' };
      const proc = {
        ...(kind === 'http' ? existing : withInput(existing, tx)),
        inbox: [...existing.inbox, delivery],
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.delivered', payload: { pid, kind, bytes: data.length } }];
      return stepIf(cur, proc, input, tx, ctx, events);
    }

    if (action === 'resize') {
      if (!checkPermission(existing.permissions.deliver, existing, tx, ctx) && !checkPermission(existing.permissions.signal, existing, tx, ctx)) {
        return { ok: false, code: 'proc:resize_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
      if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      const nextTty = parseTty({ ...(existing.tty ?? {}), cols: input.cols, rows: input.rows });
      if (!nextTty) return { ok: false, code: 'proc:invalid_tty' };
      const sendSig = input.signal !== false;
      const proc = {
        ...existing,
        tty: nextTty,
        inbox: sendSig ? withSignal(existing.inbox, 'SIGWINCH', tx, nowMs) : existing.inbox,
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.resized', payload: { pid, cols: nextTty.cols, rows: nextTty.rows } }];
      return stepIf(cur, proc, input, tx, ctx, events);
    }

    if (action === 'signal') {
      const sig = typeof input.signal === 'string' && Object.hasOwn(SIGNAL_NUMBERS, input.signal) ? input.signal : 'SIGTERM';
      // An interrupt key follows the deliver rule too; ending a process from outside (SIGTERM,
      // SIGKILL, an immediate signal) stays with the signal rule.
      const typed = TERMINAL_SIGNALS.has(sig) && input.immediate !== true;
      if (!checkPermission(existing.permissions.signal, existing, tx, ctx) &&
          !(typed && checkPermission(existing.permissions.deliver, existing, tx, ctx))) {
        return { ok: false, code: 'proc:signal_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:already_terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
      const signo = SIGNAL_NUMBERS[sig];
      if (sig === 'SIGKILL' || input.immediate === true) {
        // Its child processes end with it; a parent waiting for it goes on.
        const events = [];
        const killed = killGroup(cur, pid, sig, signo, tx, ctx, events, { left: MAX_CHAINED_QUANTA });
        if (!killed.ok) return killed;
        return { ok: true, state: cur, events };
      }
      // Catchable interrupt: queued for the job's whole foreground chain, each process taking it
      // at its next quantum boundary; `step` runs the one in front in the same fact.
      const chain = foreground(cur, existing);
      const front = chain[chain.length - 1];
      if (front.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      for (const p of chain) cur.procs[p.pid] = queueSignal(cur.procs[p.pid], sig, tx, nowMs);
      // An interrupt key is typed input: it moves the prompt as a line would
      if (typed) cur.procs[pid] = withInput(cur.procs[pid], tx);
      const events = chain.map(p => ({ type: 'proc.signaled', payload: { pid: p.pid, signal: sig, signo } }));
      return stepIf(cur, cur.procs[front.pid], input, tx, ctx, events);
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
        const records = existing.stepHistory;
        /** @type {typeof existing | null} */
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
          const { stdoutBytes: _stdout, stdoutDeltaBytes: _delta, stdoutDeltaRef: _ref, childBytesSkipped: _skipped, ...past } = existing;
          source = { ...past, step: selected.step, checkpointRoot: selected.checkpointRoot, ramRoot: selected.ramRoot,
            frame: selected.frame, stdout: typeof selected.stdout === 'string' ? selected.stdout : '',
            ...(selected.stdoutBytes === undefined ? {} : { stdoutBytes: selected.stdoutBytes }),
            status: 'yielded', waitReason: null, httpRequest: null, nextDeadlineMs: null,
            openFds: [], stdoutDelta: '', resultValue: null, exitCode: null, lastSignal: null };
        }
      }
      const childPid = typeof input.childPid === 'string' && PID_RE.test(input.childPid)
        ? input.childPid
        : `${pid}-${tx.opId.slice(0, 8)}`;
      if (cur.procs[childPid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
      const capabilities = attenuate(existing.capabilities, input.capabilities);
      if (!capabilities || capabilities.fuelBudget <= Number(existing.fuelUsed)) {
        return { ok: false, code: 'proc:invalid_capabilities' };
      }

      // A fork of a process of a job's tree is a process of that tree with a PID of its own.
      const leaderPid = existing.group ?? pid;
      const guestPid = existing.guestPid !== undefined ? Math.max(cur.procs[leaderPid]?.nextGuestPid ?? 2, existing.guestPid + 1) : undefined;
      if (guestPid !== undefined && guestPid >= PID_MAX) return { ok: false, code: 'proc:pid_exhausted' };
      const child = {
        ...source,
        capabilities,
        pid: childPid,
        parentPid: pid,
        children: [],
        ...(guestPid !== undefined ? { guestPid } : {}),
        // It has no children of its own yet, and nothing set aside for them.
        ...(source.reserved !== undefined ? { reserved: '0' } : {}),
        ...(source.reservation !== undefined ? { reservation: '0' } : {}),
        ...(source.checkpointRoot !== null ? { forked: true } : {}),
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
      const running = source.checkpointRoot !== null && existing.status !== 'exited' && existing.status !== 'killed';
      cur.procs[pid] = { ...existing, children: [...existing.children, childPid],
        ...(running ? { forks: { ...existing.forks, [source === existing ? 'here' : 'earlier']: true } } : {}) };
      if (guestPid !== undefined && cur.procs[leaderPid] !== undefined) cur.procs[leaderPid] = { ...cur.procs[leaderPid], nextGuestPid: guestPid + 1 };
      cur.procs[childPid] = child;
      cur.order.push(childPid);
      // It holds the ends of pipes between processes its process holds now, as after fork(2). A
      // fork of an earlier step holds none: the ends in its checkpoint read end of file.
      if (source === existing) holdPipesOf(cur, pid, childPid);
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
      return typeof q.pid === 'string' ? (getOwn(cur.procs, q.pid) ?? null) : null;
    }
    if (kind === 'pipes') {
      // Each pipe between processes: the bytes it holds and the processes holding each end.
      const pipes = cur.pipes ?? {};
      return Object.keys(pipes).sort().map(id => ({ id, bytes: pipes[id].bytes, readers: pipes[id].readers, writers: pipes[id].writers }));
    }
    if (kind === 'tree') {
      return Object.values(cur.procs).map(p => ({
        pid: p.pid,
        parentPid: p.parentPid,
        children: p.children,
        status: p.status,
        lifecycle: p.lifecycle,
        waitReason: p.waitReason,
        ...(p.command ? { command: p.command, group: p.group } : {}),
        ...(p.waitPid != null ? { waitPid: p.waitPid } : {}),
        ...(p.signal != null ? { signal: p.signal } : {}),
        step: p.step,
        exitCode: p.exitCode,
        nextDeadlineMs: p.nextDeadlineMs,
        inboxLen: p.inbox.length,
        pendingContinuation: p.pendingContinuation,
        openFds: p.openFds,
        fuelUsed: p.fuelUsed ?? '0',
        maxFuel: Math.min(p.halt.maxFuel, p.capabilities?.fuelBudget ?? p.halt.maxFuel),
        capabilities: p.capabilities,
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
        capabilities: ['spawn', 'step', 'deliver', 'resize', 'signal', 'fork', 'setPermissions', 'vfs', 'tty', 'canvas-frame', 'await_http', 'timers'],
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
        supportsInterrupts: true,
        supportsExpectedProcess: true,
        commands: {
          spawn: { description: 'Start an ephemeral or resident process with deterministic halt, tty & permission policies' },
          step: { description: 'Advance a suspended process by one bounded quantum (enforces permissions.compute)' },
          deliver: { description: 'Send stdin or message payload into a suspended process inbox (optional immediate step; `inputAfter`: only right after that input)' },
          resize: { description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH + step' },
          signal: { description: 'Send SIGKILL or enqueue a catchable interrupt (SIGINT/SIGTERM/SIGUSR1/SIGHUP/SIGWINCH)' },
          fork: { description: 'O(1) CoW fork a live process into a child PID sharing checkpointRoot and ramRoot' },
          setPermissions: { description: 'Change a running process\'s permissions (its owner or an administrator), its child processes too' },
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
        { name: 'setPermissions', description: 'Change a running process\'s permissions (owner or administrator)', input: anyObj },
      ],
      queries: [
        { name: 'list', description: 'List all processes in the tree', input: anyObj },
        { name: 'get', description: 'Read one process by pid', input: anyObj },
        { name: 'tree', description: 'Read process hierarchy and lifecycle statuses', input: anyObj },
        { name: 'pipes', description: 'Read the pipes between processes: bytes held and the processes holding each end', input: anyObj },
        { name: 'describe', description: 'Unified chronolog-tool/v1 descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procTreeComponent);
