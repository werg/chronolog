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
 *   them on a running process (`setPermissions`).
 * - Deterministic `deliver` inbox (`stdin` | `message`) driving incoming information into a
 *   suspended continuation (with optional immediate `step: true` in the same fact).
 * - A process's typed input is a stream: `lastInput` names the fact of the last input that reached
 *   it (a `stdin` or `message` delivery, an interrupt key). Typed input is an append and names
 *   nothing; a `deliver` naming `inputAfter` (that fact, or null for none) lands only right after
 *   it (`proc:input_moved` otherwise), for input whose meaning depends on the prompt it was typed
 *   at. A resize, a step, or any other process's write moves nothing it names.
 * - A step, non-HTTP delivery, signal or resize may name `expectedProcess` (the addressed PID's
 *   stateRoot and incarnation). Check it after permissions, before forwarding or stepping. A step's
 *   `fence` (`incarnation`, `consumedStepId` and `checkpoint`, the checkpoint's bare hash) must hold as well.
 * - Catchable interrupts & hard kills via `signal` (`SIGINT`, `SIGTERM`, `SIGUSR1`, `SIGHUP`, `SIGKILL`); the
 *   interrupt keys' signals (`SIGINT`, `SIGQUIT`) follow the `deliver` rule as well, like typed input.
 * - Permissioned continuation stepping (`step`) with continuation fencing and 4 KiB Merkle-paged
 *   `ramRoot` + `checkpointRoot`; what a step writes is applied to its topics with it (`applies`).
 * - O(1) CoW `fork` cloning a child PID sharing `checkpointRoot` & `ramRoot` with zero bytes copied.
 * - Optional `spawn` `packages` (name -> content ref): mounted read-only at `/pkg/<name>` over the
 *   descriptor's own, as for a one-shot run. They are part of the process (`stateRoot`) and of
 *   every step's inputs, and a fork keeps them.
 * - A row is a job: the program it was started with and every process that program and its children
 *   start, which take turns within a step (docs/WASI_PROCESSES.md, "A long-running job"). One
 *   checkpoint holds them all with their pipes, and one step runs whichever can go on. `processes`
 *   lists them where there is more than the first, and `leader` says how that one ended when others
 *   go on without it. Input and signals reach the process group at the job's terminal.
 * - What a job asks of the world outside through `/dev/http` is in `exchanges`, each with how much of its answer has come (`n` parts, `got` bytes of
 *   the body) and how much of that its program has read (`taken`). The owner's device answers them with `deliver { kind: 'http', answers }`, in parts as they come
 *   and whatever else the job does (docs/PROC_HTTP.md).
 * - A job that waits to hear of changes to the drive says in `watching` which paths (`paths`, one that ends in `/` with all below it) and what tree the drive
 *   had when it looked (`drive`). Whoever sees another one there sends `step { wake: 'drive' }`. Where the job has seen that tree by then, nothing happens.
 * - A step's writes go out as its author's, so a process of a job writes only in steps that a device of its account signs: the
 *   account of who started the job, and from when the process reads what another typed or sent, that one's. In other steps it
 *   goes on up to its first write. `waitsFor` names the accounts that some wait for, whose `step` moves them.
 * - A process that waits for an HTTP response names its request (`httpRequest`). Where another
 *   process of its job waits for something else, that is the row's `waitReason`, and the job can be
 *   stepped meanwhile.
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
const CAS_REF_RE = /^cas:sha256-[a-f0-9]{64}$/;
const PERMISSION_KINDS = ['compute', 'deliver', 'signal', 'fork'];

// The signals a terminal's keys raise (^C, ^\): typed input the tty turns into a signal, so whoever
// may type into a process may send them, as the line discipline does for its own ISIG characters.
const TERMINAL_SIGNALS = new Set(['SIGINT', 'SIGQUIT']);

/** Accounts whose last device a process knows (`typedOn`). */
const MAX_TYPISTS = 64;
/** The process with `tx`'s input last in its stream (`lastInput`), and the device that its account typed it on. */
const withInput = (proc, tx) => {
  const { [principalOf(tx)]: _before, ...others } = proc.typedOn ?? {};
  return { ...proc, lastInput: tx.opId, typedOn: { ...Object.fromEntries(Object.entries(others).slice(1 - MAX_TYPISTS)), [principalOf(tx)]: String(tx.author) } };
};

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
    };
  }
  return {
    format: PROC_TREE_FORMAT,
    drive: typeof state.drive === 'string' ? state.drive : 'vfs',
    procs: { ...(state.procs || {}) },
    order: Array.isArray(state.order) ? state.order.slice() : [],
  };
}

// What the clock of whoever ran this said, as a process reads it: never less than at its step before, since two people's clocks may be apart. Whatever
// a process keeps or waits for is of this clock. The date of the entry (`tx.authorTimestampMs`) is not for it: a long run is dated after it ran.
const clockOf = (tx, proc) => Math.max(Number(tx.clockMs || 0), proc?.lastTimeMs ?? 0);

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
    : c?.command === 'utimes' && args?.list === undefined ? Object.keys(args?.times ?? {})
    : ['writeFile', 'writeTree', 'delete', 'mkdir', 'symlink', 'chmod', 'utimes'].includes(c?.command) ? [args?.path] : null;
  return paths !== null && paths.every(path => typeof path === 'string' &&
    path.startsWith('/') && !path.includes('\0') && !path.includes('\\') &&
    // A tree of files may go to the drive's root: anywhere on it, so only where all of it is allowed.
    (path === '/' ? c.command === 'writeTree' && (allowed === undefined || allowed.includes('/mnt'))
      : !path.slice(1).split('/').some(part => !part || part === '.' || part === '..' || part.length > 255) &&
        (allowed === undefined || allowed.some(prefix => '/mnt' + path === prefix || ('/mnt' + path).startsWith(prefix + '/')))));
}

/** Where a part keeps what its processes wrote, topic by topic, until it returns it as `applies`. The state never holds it. */
const SENT = Symbol('sent');

function send(cur, topic, commands) {
  if (commands.length === 0) return;
  cur[SENT] ??= new Map();
  cur[SENT].set(topic, [...(cur[SENT].get(topic) ?? []), ...commands]);
}

function sendWrites(cur, ran) {
  send(cur, cur.drive, ran.driveCommands);
  for (const [topic, commands] of Object.entries(ran.writes ?? {})) send(cur, topic, commands);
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
    httpRequest: p.httpRequest,
    ...(p.exchanges ? { exchanges: p.exchanges } : {}),
    ...(p.watching ? { watching: p.watching } : {}),
    ...(p.waitsFor ? { waitsFor: p.waitsFor } : {}),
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

// `checkpoint` is the checkpoint's bare hash. A `cas:` reference in a command is content that the
// command brings along: each step would send the whole memory that the step before it changed.
function matchesFence(proc, fence) {
  return proc.pendingContinuation && fence && typeof fence === 'object' &&
    fence.incarnation === proc.incarnation &&
    typeof fence.checkpoint === 'string' && `cas:sha256-${fence.checkpoint}` === proc.checkpointRoot &&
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

// Parts of the answers to the exchanges that a process has with the world outside (`proc.exchanges`,
// docs/PROC_HTTP.md). They come as the owner's device gets them, without a fence: what a delivery says
// that came before, or of an exchange that is over, changes nothing, and one that leaves a part out is refused.
const EXCHANGE_ERRORS = ['denied', 'blocked', 'network', 'timeout', 'too_large', 'offline', 'uncertain', 'invalid'];
const MAX_ANSWERS_BYTES = 32768;
/** What of an answer may be there that its program has not read: the device keeps the rest until it has. */
export const EXCHANGE_WINDOW_BYTES = 1048576;
const MAX_PART_BYTES = 16777216;
const hasOnly = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).every(k => keys.includes(k));

function isAnswerPart(part) {
  if (!hasOnly(part, ['head', 'data', 'size', 'end', 'error', 'detail'])) return false;
  const only = keys => hasOnly(part, keys);
  if (part.head !== undefined) {
    const { head } = part;
    return only(['head']) && hasOnly(head, ['status', 'headers', 'url']) && isHttpStatus(head.status) && typeof head.url === 'string' &&
      Array.isArray(head.headers) && head.headers.every(h => Array.isArray(h) && h.length === 2 && h.every(t => typeof t === 'string'));
  }
  if (part.data !== undefined) {
    if (!only(['data', 'size']) || !Number.isSafeInteger(part.size) || part.size < 1 || part.size > MAX_PART_BYTES) return false;
    if (typeof part.data === 'string') {
      return part.data.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(part.data) && part.size === part.data.length / 4 * 3 - (part.data.match(/=*$/)[0].length);
    }
    return hasOnly(part.data, ['bodyRef', 'content']) && typeof part.data.bodyRef === 'string' && CAS_REF_RE.test(part.data.bodyRef) &&
      part.data.bodyRef === 'cas:sha256-' + (part.data.content?.hash ?? part.data.content?.id);
  }
  if (part.end !== undefined) return only(['end']) && part.end === true;
  return only(['error', 'detail']) && EXCHANGE_ERRORS.includes(part.error) && (part.detail === undefined || (typeof part.detail === 'string' && part.detail.length <= 1024));
}

// An answer whose first part this is says who let the request out and by which way, like a receipt: a refusal has no way.
function isFirstAnswer({ approval, via, signer, parts }, tx) {
  const [first] = parts;
  if (signer !== tx.author || (first.head === undefined && first.error === undefined)) return false;
  if (approval === 'denied') return via === undefined && parts.length === 1 && HTTP_REFUSALS.includes(first.error);
  return (approval === 'once' || approval === 'origin') && (via === undefined ? first.error !== undefined : HTTP_ROUTES.includes(via));
}

/** What of `answers` is new to the process: `code` where it cannot be taken; else its `exchanges` with it, and `fresh`, which is empty where nothing is. */
function takeAnswers(proc, answers, tx) {
  const invalid = { code: 'proc:invalid_receipt' };
  if (answers.length === 0 || jsonBytes(answers) > MAX_ANSWERS_BYTES) return invalid;
  const exchanges = proc.exchanges.slice(), fresh = [], content = [];
  for (const answer of answers) {
    if (!hasOnly(answer, ['id', 'digest', 'n', 'parts', 'approval', 'via', 'signer']) || !Number.isSafeInteger(answer.id) || !Number.isSafeInteger(answer.n) || answer.n < 0 ||
        !Array.isArray(answer.parts) || answer.parts.length === 0 || !answer.parts.every(isAnswerPart)) return invalid;
    const { id, n, parts } = answer, at = exchanges.findIndex(x => x.id === id);
    if (at < 0) continue;
    if (answer.digest !== exchanges[at].digest) return invalid;
    if (n === 0 ? !isFirstAnswer(answer, tx) : ['approval', 'via', 'signer'].some(k => answer[k] !== undefined)) return invalid;
    // One head before all else, and nothing after the end
    if (parts.some((part, i) => (part.head !== undefined && n + i > 0) || ((part.end !== undefined || part.error !== undefined) && i < parts.length - 1))) return invalid;
    const x = { ...exchanges[at] };
    if (principalOf(tx) !== (x.account ?? proc.owner)) return { code: 'proc:http_owner_required' };
    if (x.over) continue;
    if (n > x.n) return { code: 'proc:http_gap' };
    const rest = parts.slice(x.n - n);
    for (const part of rest) {
      if (part.data !== undefined) {
        if (x.got - x.taken >= EXCHANGE_WINDOW_BYTES) return { code: 'proc:http_window' };
        x.got += part.size;
        if (typeof part.data !== 'string') content.push(part.data.content);
      }
      x.n++;
      if (part.end !== undefined || part.error !== undefined) x.over = true;
    }
    if (rest.length === 0) continue;
    exchanges[at] = x;
    fresh.push({ id, n: x.n - rest.length, parts: rest.map(part => part.data === undefined || typeof part.data === 'string' ? part : { data: { bodyRef: part.data.bodyRef }, size: part.size }) });
  }
  return { exchanges, fresh, content };
}

/**
 * The exchanges that a step says the job of `proc` has, with the parts that still wait in `inbox`, and each with the `device` that is to answer it where
 * that is not the one that started the job: the one its account last typed on as it was asked.
 */
function withWaitingAnswers(exchanges, inbox, proc) {
  const deviceOf = x => {
    const known = proc.exchanges?.find(({ id }) => id === x.id), device = known === undefined ? proc.typedOn?.[x.account ?? proc.owner] : known.device;
    return device === undefined || (x.account === undefined && device === proc.ownerKey) ? {} : { device };
  };
  const byId = new Map(exchanges.map(x => [x.id, { ...x, ...deviceOf(x) }]));
  for (const d of inbox) {
    if (d.kind !== 'http' || d.requestId !== undefined) continue;
    for (const { id, parts } of JSON.parse(d.data)) {
      const x = byId.get(id);
      if (x === undefined) continue;
      for (const part of parts) {
        x.n++;
        x.got += part.size ?? 0;
        if (part.end !== undefined || part.error !== undefined) x.over = true;
      }
    }
  }
  return [...byId.values()];
}

function ended(proc) {
  return proc.status === 'exited' || proc.status === 'killed';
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

// The whole length of a stream whose text is only the end of it (`stdoutBytes`, `stderrBytes`,
// `stdoutDeltaBytes`), or undefined: the text is all of it.
const wholeBytes = value => Number.isSafeInteger(value) && value > 0 ? value : undefined;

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
  const fact = tx.factId ?? tx.opId, before = proc.deltaFact === fact ? { text, bytes, ref: blob } : { text: '' };
  const ref = shown.ref ?? before.ref;
  return { ...rest, stdoutDelta: before.text + shown.text, deltaFact: fact,
    ...(ref === undefined ? {} : { stdoutDeltaRef: ref,
      stdoutDeltaBytes: (before.bytes ?? utf8Length(before.text)) + (shown.bytes ?? utf8Length(shown.text)) }) };
}

// The most a derivation's inputs hold (canonical JSON), and what of it input leaves free for what the row gains before a step takes it.
const REQUEST_LIMITS = { maxBytes: 65536, maxNodes: 8192, maxDepth: 32 };
const REQUEST_SPARE = 16384;
// The bytes of `value` there, or Infinity past what any of this could hold.
const jsonBytes = value => {
  try { return utf8Length(canonicalJson(value, { maxBytes: 1 << 21, maxNodes: 65536, maxDepth: 32 })); } catch { return Infinity; }
};
const fitsRequest = inputs => {
  try { canonicalJson(inputs, REQUEST_LIMITS); return true; } catch { return false; }
};

// What a step takes of what waits for its job, in order, and what is left for the next one: as much as
// a derivation's inputs hold beside `inputs`. A receipt goes first. A step has room for any of it (`takesInput`).
function takeInbox(inputs, inbox) {
  if (inbox.length === 0 || fitsRequest(withDeliveries(inputs, inbox))) return { deliveries: inbox, left: [] };
  const receipt = d => d.kind === 'http' && d.requestId !== undefined;
  const all = [...inbox.filter(receipt), ...inbox.filter(d => !receipt(d))];
  let free = REQUEST_LIMITS.maxBytes - jsonBytes(withDeliveries(inputs, [{}])), taken = 0;
  while (taken < all.length && (free -= jsonBytes(all[taken]) + 1) >= 0) taken++;
  return { deliveries: all.slice(0, taken), left: all.slice(taken) };
}

const withDeliveries = (inputs, deliveries) =>
  deliveries.length === 0 ? inputs : { ...inputs, quantum: { ...inputs.quantum, deliveries } };

// Whether the input that waits for a job and `d` fit one step of it together. A receipt goes first, in the step of the same fact.
function takesInput(cur, proc, d, tx) {
  const receipt = d.kind === 'http' && d.requestId !== undefined;
  if (!receipt && proc.inbox.length >= MAX_INBOX) return false;
  const waiting = receipt ? [d] : [...proc.inbox, d];
  return jsonBytes(withDeliveries(stepInputs(cur, proc, proc.halt.quantumFuel, tx), waiting)) <= REQUEST_LIMITS.maxBytes - (receipt ? 0 : REQUEST_SPARE);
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

function killProc(proc, sig, signo, nowMs) {
  const { processes, leader, exchanges, watching, waitsFor, ...existing } = proc;
  const killed = {
    ...existing,
    status: 'killed',
    waitReason: null,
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

// Run a step of a stored process in this fact.
function runStored(cur, proc, tx, ctx, opts, events) {
  const ran = runOneQuantum(cur, proc, tx, ctx, opts);
  if (!ran.ok) return ran;
  cur.procs[proc.pid] = ran.proc;
  events.push(ran.event);
  sendWrites(cur, ran);
  return { ok: true };
}

/** Whether all that a job waits for is an HTTP response. */
const onlyHttp = proc => proc.httpRequest !== null && typeof proc.waitReason === 'string' && proc.waitReason.startsWith('http:');

// Store a process changed by an action, and with `step: true` run its quantum in the same fact.
function stepIf(cur, proc, input, tx, ctx, events) {
  if (input.step === true) {
    if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
      return { ok: false, code: 'proc:compute_denied' };
    }
    const ran = runStored(cur, proc, tx, ctx, input, events);
    if (!ran.ok) return ran;
    return { ok: true, state: cur, events };
  }
  cur.procs[proc.pid] = proc;
  return { ok: true, state: cur, events };
}

// What one changed drive path costs at most: its entry, its leaf of the tree and its share of the
// branches written (64 each), what is read for them (8 each), and the command that names it.
const PATH_FUEL = 200;
const MAX_STEP_PATHS = 5000;

// The inputs of a process's next step, without what waits in its inbox.
function stepInputs(cur, proc, quantumFuel, tx) {
  const { capabilities } = proc;
  return {
    quantum: {
      inspect: true,
      ...capabilities,
      // The drive takes its files alone, and a process tree nothing of its own processes.
      ...(capabilities.topicWrites ? { topicWrites: capabilities.topicWrites.filter(t => t !== cur.drive && t !== tx.updates?.[tx.updateIndex]?.topic) } : {}),
      entry: proc.entry,
      args: proc.args,
      ...(proc.wasi ? { wasi: true, argv: proc.argv, env: proc.env, ...(proc.tty ? { tty: proc.tty } : {}), ...(proc.checkpointRoot === null && proc.initialStdin ? { stdin: proc.initialStdin } : {}) } : {}),
      fuelPolicy: proc.halt.fuelPolicy,
      maxFuel: proc.halt.maxFuel,
      quantumFuel,
      // A step that ends for its fuel alone may be noted, not saved. In a log whose process tree is an older release each saves, as it did when it was written.
      noted: true,
      // The drive takes a step's changes in this command's part, which must be able to pay for them.
      paths: Math.max(1, Math.min(MAX_STEP_PATHS, Math.floor(tx.factFuel / PATH_FUEL))),
      ...(proc.checkpointRoot !== null ? { checkpointRoot: proc.checkpointRoot } : {}),
      // What the process it is a fork of had written and not sent yet, that one sends.
      ...(proc.forked ? { forked: true } : {}),
      // And one that was forked keeps what its files in /src were then.
      ...(proc.forks ? { forks: proc.forks } : {}),
      // Who started the job, and whose writes this step sends.
      owner: proc.owner,
      signer: principalOf(tx),
    },
    // The packages are inputs: a replay or a fork reads the same `/pkg` bytes.
    ...(proc.packages ? { packages: proc.packages } : {}),
    timeMs: clockOf(tx, proc),
    intentId: tx.opId,
    elapsedMs: clockOf(tx, proc) - proc.startedMs,
  };
}

function runOneQuantum(cur, proc, tx, ctx, opts) {
  const nowMs = clockOf(tx, proc);
  const requestedFuel = Number.isSafeInteger(opts?.quantumFuel) && opts.quantumFuel > 0
    ? Math.min(opts.quantumFuel, proc.halt.maxFuel)
    : proc.halt.quantumFuel;
  const { capabilities } = proc;
  const budget = capabilities.fuelBudget;
  const quantumFuel = budget === undefined ? requestedFuel : Math.min(requestedFuel, Number(BigInt(budget) - BigInt(proc.fuelUsed)));
  if (!(quantumFuel > 0)) return { ok: false, code: 'proc:fuel_budget' };
  const driveState = typeof ctx.topic === 'function' ? ctx.topic(cur.drive) : undefined;
  const context = driveState != null ? { drive: driveState } : {};
  const inputs = stepInputs(cur, proc, quantumFuel, tx);
  const { deliveries, left } = takeInbox(inputs, proc.inbox);
  const run = withDeliveries(inputs, deliveries);
  // A start is asked for without the time and the id, and where the starter alone has any part in it, without accounts: so it is
  // one run for everybody who starts the program like this, and with all of them only for a program that looks at one
  const { timeMs: _time, intentId: _id, elapsedMs: _elapsed, ...start } = run;
  const { owner: _owner, signer: _signer, ...anybody } = start.quantum;
  const alone = principalOf(tx) === proc.owner && deliveries.every(d => d.author === undefined || d.author === proc.owner);
  let out = proc.checkpointRoot === null ? derive({ fn: proc.descriptorRef, inputs: { ...start, quantum: { ...(alone ? anybody : start.quantum), shared: true } }, context }) : undefined;
  if (out === undefined || out?.rejected === 'wasi:needs_time_and_id') out = derive({ fn: proc.descriptorRef, inputs: run, context });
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
  const { stdoutBytes, stderrBytes, forked, forks, processes, leader, exchanges, watching, waitsFor, ...kept } = proc;
  const wholeStdout = typeof out.stdout === 'string' ? wholeBytes(out.stdoutBytes) : stdoutBytes;
  const wholeStderr = typeof out.stderr === 'string' ? wholeBytes(out.stderrBytes) : stderrBytes;
  const next = {
    // What a terminal shows of this fact: also what steps before it in the fact showed.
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
    frame: out.frame !== undefined ? out.frame : proc.frame,
    tty: withMode(proc.tty, out.tty),
  };
  const driveCommands = out.commands ?? [];
  // Check even trusted claim outputs and unrestricted processes before staging them.
  if (!Array.isArray(driveCommands) || !driveCommands.every(c => canStageDriveCommand(c, capabilities.vfsAllow))) {
    return { ok: false, code: 'proc:path_denied' };
  }
  if ((out.writes && Object.keys(out.writes).some(topic => !capabilities.topicWrites?.includes(topic))) ||
      (driveCommands.length > 0 && capabilities.topicWrites && !capabilities.topicWrites.includes(cur.drive))) {
    return { ok: false, code: 'proc:topic_denied' };
  }

  if (out.status === 'suspended') {
    if (proc.halt.mode === 'runToCompletion' || proc.halt.onSuspend === 'abort') {
      return { ok: false, code: 'proc:halt_budget_exceeded' };
    }
    const http = out.httpRequest ?? null;
    const waitReason = (http !== null && out.waitReason === 'http:' + http.id) || out.waitReason === 'stdin' || out.waitReason === 'input' || out.waitReason === 'writer' ? out.waitReason : 'quantum';
    const wakeAtMs = Number.isSafeInteger(out.waitTimeoutMs) && out.waitTimeoutMs > 0
      ? nowMs + out.waitTimeoutMs
      : http === null && Number.isSafeInteger(opts?.wakeAtMs) ? opts.wakeAtMs : null;
    if (wakeAtMs !== null && !Number.isSafeInteger(wakeAtMs)) return { ok: false, code: 'proc:invalid_deadline' };
    next.status = waitReason === 'quantum' ? 'yielded' : 'waiting';
    next.httpRequest = http;
    next.waitReason = waitReason;
    if (Array.isArray(out.processes)) next.processes = out.processes;
    if (out.leader !== undefined) next.leader = out.leader;
    if (Array.isArray(out.exchanges)) next.exchanges = withWaitingAnswers(out.exchanges, left, proc);
    if (out.watching !== undefined) next.watching = out.watching;
    if (Array.isArray(out.waitsFor)) next.waitsFor = out.waitsFor;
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
      writes: out.writes,
      event: { type: 'proc.suspended', payload: { pid: next.pid, status: next.status, waitReason, stepId: tx.opId, checkpointRoot: next.checkpointRoot, ramRoot: next.ramRoot } },
    };
  }

  next.status = 'exited';
  next.inbox = [];
  next.waitReason = null;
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
    driveCommands,
    writes: out.writes,
    event: { type: 'proc.exited', payload: { pid: next.pid, exitCode: next.exitCode, value: next.resultValue, ramRoot: next.ramRoot } },
  };
}

export const procTreeComponent = {
  reduce(state, tx, ctx) {
    const out = procTreeComponent.run(state, tx, ctx);
    const sent = out.ok === true ? out.state?.[SENT] : undefined;
    if (sent === undefined) return out;
    delete out.state[SENT];
    // The fold hands them on right after this part (docs/PARALLEL_FOLDS.md); a topic that refuses, or that the writer may not write to, refuses it
    return { ...out, applies: [...sent.keys()].sort().map(topic => ({ topic, commands: sent.get(topic) })) };
  },

  run(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'step';
    const cur = normalizeState(state);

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
      // The checkpoint of a job that had run for so long: what it waits for goes on from there
      const initialElapsedMs = input.initialElapsedMs ?? 0;
      if (!Number.isSafeInteger(initialElapsedMs) || initialElapsedMs < 0) return { ok: false, code: 'proc:invalid_initial_elapsed' };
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
        createdAtMs: clockOf(tx),
        // Where its waits and its monotonic clock count from, also in a fork
        startedMs: clockOf(tx) - initialElapsedMs,
        lastTimeMs: clockOf(tx),
        /** @type {string | null} */
        stateRoot: null,
      };
      rememberStep(proc, tx);
      proc.stateRoot = computeProcRoot(proc);

      /** @type {({ type: string, payload: Record<string, unknown> } | undefined)[]} */
      const events = [{ type: 'proc.spawned', payload: { pid, parentPid, lifecycle, haltMode: halt.mode } }];
      const runFirst = input.runFirstQuantum !== false;
      if (runFirst) {
        const ran = runStored(cur, proc, tx, ctx, input, events);
        if (!ran.ok) return ran;
        proc = cur.procs[pid];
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
    const nowMs = clockOf(tx, existing);

    if (action === 'setPermissions') {
      // The owner or an administrator, on a process that has not ended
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
      cur.procs[pid] = { ...existing, permissions };
      return { ok: true, state: cur, events: [{ type: 'proc.permissions', payload: { pid, permissions } }] };
    }

    if (action === 'step') {
      if (!checkPermission(existing.permissions.compute, existing, tx, ctx)) {
        return { ok: false, code: 'proc:compute_denied' };
      }
      if (input.wake !== undefined) {
        if (input.wake !== 'drive') return { ok: false, code: 'proc:invalid_wake' };
        // It may come late, twice or from several devices, so it needs no fence: the job looks once at each drive
        if (ended(existing) || !existing.watching || existing.watching.drive === (ctx.topic(cur.drive)?.treeRoot ?? null)) {
          return { ok: true, state, events: [{ type: 'proc.ignored', payload: { pid, kind: 'wake' } }] };
        }
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
      let proc = { ...existing, consumedSteps: { ...existing.consumedSteps } };
      // A signal ends any wait
      // Whoever processes of the job wait for to write for them has something to do without any input
      const awaited = proc.waitsFor?.includes(principalOf(tx)) === true;
      if (onlyHttp(proc) && !awaited && !proc.inbox.some(d => d.kind === 'signal')) return { ok: false, code: 'proc:http_pending' };
      if (input.deadlineMs !== undefined) {
        if (!matchesFence(proc, input.fence)) return { ok: false, code: 'proc:continuation_fenced' };
        if (!Number.isSafeInteger(input.deadlineMs) || input.deadlineMs !== proc.nextDeadlineMs || nowMs < input.deadlineMs) {
          return { ok: false, code: 'proc:deadline_not_due' };
        }
        if (proc.waitReason === 'input') {
          proc.inbox = [...proc.inbox, { kind: 'timer', timestampMs: nowMs, deadlineMs: input.deadlineMs }];
        }
      } else if (proc.status === 'waiting' && proc.inbox.length === 0 && input.wake === undefined && !awaited) {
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
      const ran = runStored(cur, proc, tx, ctx, input, events);
      if (!ran.ok) return ran;
      return { ok: true, state: cur, events };
    }

    if (action === 'deliver' && input.kind === 'http' && Array.isArray(input.answers)) {
      const ignored = { ok: true, state, events: [{ type: 'proc.ignored', payload: { pid, kind: 'http' } }] };
      if (ended(existing) || input.incarnation !== existing.incarnation || !existing.exchanges) return ignored;
      const taken = takeAnswers(existing, input.answers, tx);
      if (taken.code !== undefined) return { ok: false, code: taken.code };
      if (taken.fresh.length === 0) return ignored;
      const data = canonicalJson(taken.fresh, REQUEST_LIMITS);
      // The content that it names is of the state as long as it waits
      const delivery = { kind: 'http', data, ...(taken.content.length > 0 ? { content: taken.content } : {}), author: principalOf(tx), opId: tx.opId, timestampMs: nowMs };
      if (!takesInput(cur, existing, delivery, tx)) return { ok: false, code: 'proc:inbox_full' };
      const proc = { ...existing, exchanges: taken.exchanges, inbox: [...existing.inbox, delivery], lastTimeMs: nowMs };
      proc.stateRoot = computeProcRoot(proc);
      return stepIf(cur, proc, onlyHttp(existing) ? {} : input, tx, ctx, [{ type: 'proc.delivered', payload: { pid, kind: 'http', bytes: data.length } }]);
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
      if (kind === 'http') {
        // Its job may have gone on since it was asked for: the request it answers is what has to be there still
        if (input.fence?.incarnation !== existing.incarnation || !existing.httpRequest ||
            input.requestId !== existing.httpRequest.id || input.step !== true) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
      } else {
        const refused = checkExpectedProcess(existing, input.expectedProcess);
        if (refused) return refused;
        if (onlyHttp(existing) && input.step === true) return { ok: false, code: 'proc:http_pending' };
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
      if (onlyHttp(existing) && input.step === true) return { ok: false, code: 'proc:http_pending' };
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
        // Its whole job ends with it
        cur.procs[pid] = killProc(existing, sig, signo, nowMs);
        return { ok: true, state: cur, events: [{ type: 'proc.killed', payload: { pid, signal: sig, exitCode: 128 + signo } }] };
      }
      // Queued for the process group at the job's terminal, each process of which takes it at its next stop; `step` runs them in
      // the same fact. An interrupt key is typed input: it moves the prompt as a line would
      const signalled = queueSignal(existing, sig, tx, nowMs);
      return stepIf(cur, typed ? withInput(signalled, tx) : signalled, input, tx, ctx, [{ type: 'proc.signaled', payload: { pid, signal: sig, signo } }]);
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
      // The answers to what the process asked for are its own: its copy hears that nobody knows how they ended, in a step of its own
      const { exchanges, watching: _watching, waitsFor: _waitsFor, ...alone } = existing;
      let source = exchanges || existing.waitsFor ? { ...alone, status: 'yielded', waitReason: null, nextDeadlineMs: null } : existing, here = true;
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
          const { stdoutBytes: _stdout, stdoutDeltaBytes: _delta, stdoutDeltaRef: _ref, processes: _processes, leader: _leader, exchanges: _exchanges, watching: _seen, waitsFor: _awaited, ...past } = existing;
          here = false;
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

      const child = {
        ...source,
        capabilities,
        pid: childPid,
        parentPid: pid,
        children: [],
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
        ...(running ? { forks: { ...existing.forks, [here ? 'here' : 'earlier']: true } } : {}) };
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
      return typeof q.pid === 'string' ? (getOwn(cur.procs, q.pid) ?? null) : null;
    }
    if (kind === 'tree') {
      return Object.values(cur.procs).map(p => ({
        pid: p.pid,
        parentPid: p.parentPid,
        children: p.children,
        status: p.status,
        lifecycle: p.lifecycle,
        waitReason: p.waitReason,
        ...(p.processes ? { processes: p.processes } : {}),
        ...(p.leader ? { leader: p.leader } : {}),
        ...(p.waitsFor ? { waitsFor: p.waitsFor } : {}),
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
        capabilities: ['spawn', 'step', 'deliver', 'resize', 'signal', 'fork', 'setPermissions', 'vfs', 'tty', 'canvas-frame', 'await_http', 'exchanges', 'watching', 'timers'],
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
        supportsInterrupts: true,
        supportsExpectedProcess: true,
        commands: {
          spawn: { description: 'Start an ephemeral or resident process with deterministic halt, tty & permission policies' },
          step: { description: 'Advance a suspended process by one bounded quantum (enforces permissions.compute); `wake: "drive"`: because the drive has changed where it is `watching`' },
          deliver: { description: 'Send stdin or message payload into a suspended process inbox (optional immediate step; `inputAfter`: only right after that input), or parts of the answers of its `exchanges`' },
          resize: { description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH + step' },
          signal: { description: 'Send SIGKILL or enqueue a catchable interrupt (SIGINT/SIGTERM/SIGUSR1/SIGHUP/SIGWINCH)' },
          fork: { description: 'O(1) CoW fork a live process into a child PID sharing checkpointRoot and ramRoot' },
          setPermissions: { description: 'Change a running process\'s permissions (its owner or an administrator)' },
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
        { name: 'describe', description: 'Unified chronolog-tool/v1 descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procTreeComponent);
