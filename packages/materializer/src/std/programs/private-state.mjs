import { canonicalJson, sha256 } from 'chronolog:crypto';
import { read, size } from 'chronolog:blob';
import { derive } from 'chronolog:derive';
import { createEmpty, get, mutate, range } from 'chronolog:prolly';
import { addNote, NO_NOTES, openSealedJournal, PRIVATE_STATE_FORMAT, privateStateArgs, privateStatePurpose } from '../../../../canonical/src/private-state.ts';

/**
 * A state that the log knows only as commitments (docs/PRIVATE_STATE.md). A sealed run of a public program shows that it was changed by the program's rules.
 *
 * Config: `program`, the module whose runs count; `checker`, the descriptor of `zk` (in `derive.descriptors` too); `image`, the image of the program's
 * translation if proofs may be made with it. `adds`, the capability (`administrator`, `publisher` …) whose holders put in notes without a proof.
 * `code` and `axioms`, if the program is hidden (docs/HIDDEN_CODE.md): `program` is `run-axioms` then, and each step has the proof of the hidden run beside the one that
 * the axioms hold of it.
 * In place of `checker`, `members` and `needs`: a run waits until so many of these people ran it too and sent `vouch`. That is no proof: they see the state, and are believed.
 * A program of one's own imports `sealedRun`, `advance` and `spend`, and decides what follows from what a run says.
 */
/** @type {(code: string, detail?: string) => any} */
const no = (code, detail) => ({ ok: false, code: `private-state:${code}`, ...(detail === undefined ? {} : { detail }) });
const HASH = /^[0-9a-f]{64}$/u;
const MOST_PROOF_BYTES = 1024 * 1024;
const areHashes = list => Array.isArray(list) && list.length <= 16 && list.every(h => typeof h === 'string' && HASH.test(h)) && new Set(list).size === list.length;

/** A bundle is JSON in ASCII. */
const textOf = bytes => {
  let text = '';
  for (let at = 0; at < bytes.length; at += 8192) text += String.fromCharCode(...bytes.subarray(at, at + 8192));
  return text;
};

/** What a sealed proof opens, after every device has checked its receipt. */
function proven(bundle, purpose, checker, image) {
  const run = derive({
    fn: checker,
    inputs: { args: ['zk', 'verify', '-', '--json', '--purpose', purpose, ...(image === undefined ? [] : ['--jet-image', image])], stdin: bundle, timeMs: 0, intentId: 'private-state' },
    context: {},
  });
  return run.rejected || run.exitCode !== 0 ? no('proof', String(run.rejected ?? run.stderr).slice(0, 200)) : { ok: true, ...JSON.parse(run.stdout ?? '') };
}
/** What a run said, if it is by the topic's program, for this author and these words, and ended well. */
function saidIn(opened, program, author, says, axioms) {
  const has = (field, value) => opened[field] === value;
  if (!has('module', JSON.stringify(program))) return no('program', 'the run is by another program, or does not say by which');
  if (!has('args', JSON.stringify(privateStateArgs(author, canonicalJson(says), axioms === undefined ? undefined : canonicalJson(axioms))))) return no('args', 'the run is by somebody else, or for other words');
  if (!has('outcome', '{"exitCode":0,"outcome":"exit"}') || typeof opened.stdout !== 'string') return no('refused', 'the program refused, or the run does not show what it said');
  const said = JSON.parse(opened.stdout);
  return said.format === PRIVATE_STATE_FORMAT ? { ok: true, said } : no('program', 'the program keeps no private state');
}
const purposeOf = tx => sha256(privateStatePurpose(tx.logId, tx.updates[tx.updateIndex].topic));
function bundleOf(ref) {
  const bytes = typeof ref === 'string' ? size(ref) : null;
  return bytes === null || bytes > MOST_PROOF_BYTES ? null : textOf(read(ref, 0, bytes));
}

/** What the program said in the run that `proof` names, or a refusal. The proof has to be for this topic, by this author, and for these public words. */
export function sealedRun(tx, ctx, { proof, run, says = null }) {
  const { program, checker, image, code, axioms } = ctx.config ?? {}, hidden = code !== undefined || axioms !== undefined;
  if (typeof program !== 'string' || typeof checker !== 'string') return no('config', 'the config names no `program` or `checker`');
  if (hidden && (!HASH.test(code) || !Array.isArray(axioms))) return no('config', 'a hidden program has its `code` and its `axioms`');
  const bundle = bundleOf(proof);
  if (bundle === null) return no('proof', 'the command names no proof, or one that is too large');
  const shown = proven(bundle, purposeOf(tx), checker, image);
  if (!shown.ok) return shown;
  const { ok, said, ...why } = saidIn(shown.opened, program, tx.author, says, axioms);
  if (!ok || !hidden) return { ok, said, ...why };
  if (said.code !== code) return no('code', 'the run is by another hidden program than the topic\'s');
  // The proof of the hidden program's own run. By the reference image alone: another one names the program
  const hiddenRun = bundleOf(run), made = hiddenRun === null ? no('run', 'the command names no `run`, the proof of the hidden program\'s own run') : proven(hiddenRun, purposeOf(tx), checker);
  return !made.ok ? made : made.journal === said.run ? { ok, said } : no('run', 'the axioms are said to hold of another run');
}

/** Whether the topic goes by its members: null if by proofs, else who they are and how many it takes. */
function vouching(ctx) {
  const { checker, members, needs, code, axioms } = ctx.config ?? {};
  if (members === undefined) return { ok: true, members: null };
  if (checker !== undefined || code !== undefined || axioms !== undefined || !Array.isArray(members) || !Number.isSafeInteger(needs) || needs < 1 || needs > new Set(members).size) return no('config', 'a topic has a `checker`, or `members` and how many of them it `needs`');
  return { ok: true, members, needs };
}
/** A run waits for the members' word. Each author has one that waits; another takes its place, and nobody has vouched for that one yet. */
function ask(state, tx, { program }, { run, says = null }) {
  const bundle = bundleOf(run);
  let shown = null, id;
  try {
    const { journal, openings } = JSON.parse(bundle ?? '');
    shown = openSealedJournal(sha256, journal, openings);
    id = sha256(journal);
  } catch { /* it is no sealed run */ }
  if (!shown || shown.purpose !== purposeOf(tx)) return no('run', 'there is no such run, it is for something else, or it does not open what it says');
  const { ok, said, ...why } = saidIn(shown.opened, program, tx.author, says);
  return ok ? { ok, state: { ...state, waits: { ...state?.waits, [tx.author]: { run: id, does: tx.intent, said, vouched: [] } } }, result: { run: id } } : { ok, ...why };
}
/** A member ran it too, and the same journal came out. The command is signed by them, as every command is: nothing else is. */
function vouch(state, tx, { members, needs }, { author, run }) {
  if (!members.includes(tx.author)) return no('not_allowed', 'only a member vouches for a run');
  const { [author]: waits, ...others } = state?.waits ?? {};
  if (waits === undefined || waits.run !== run) return no('run', 'no such run of theirs waits');
  const vouched = [...new Set([...waits.vouched, tx.author])].sort();
  if (vouched.length < needs) return { ok: true, state: { ...state, waits: { ...state.waits, [author]: { ...waits, vouched } } } };
  const next = STEPS[waits.does](state, waits.said);
  return next.ok ? { ...next, state: { ...next.state, waits: others, by: vouched }, result: waits.said.says } : next;
}

/** The state with one commitment, `head`, after a run that began with it. */
export function advance(state, said) {
  if (typeof said.is !== 'string' || !HASH.test(said.is)) return no('program', 'the run is no step of a state with one head');
  if (said.was !== state?.head) return no('stale', 'the state has moved on since the run began');
  return { ok: true, state: { ...state, head: said.is, steps: (state.steps ?? 0) + 1, says: said.says } };
}

const noteKey = place => `n/${place.toString(16).padStart(8, '0')}`;

/**
 * Puts in notes. `rows` has each note by its place, each root there ever was, and the marks of those that were spent. An old root stays good: a proof takes minutes,
 * and a note that was spent since has its mark.
 */
export function addNotes(state, notes, more = []) {
  let tree = state?.tree ?? NO_NOTES;
  const ops = [...more];
  for (const note of notes) {
    const next = addNote(sha256, tree, note);
    if (next === null) return no('full');
    ops.push({ type: 'set', key: noteKey(tree.count), value: note }, { type: 'set', key: `r/${next.root}`, value: '1' });
    tree = next.tree;
  }
  return { ok: true, state: { ...state, tree, rows: mutate(state?.rows ?? createEmpty(), ops) } };
}

/** The state after a run that spent notes and made others. */
export function spend(state, said) {
  if (!areHashes(said.marks) || !areHashes(said.notes) || typeof said.root !== 'string') return no('program', 'the run spends no notes');
  if (!HASH.test(said.root) || typeof state?.rows !== 'string' || get(state.rows, `r/${said.root}`) === null) return no('root', 'these notes were never in this topic');
  if (said.marks.some(mark => get(state.rows, `m/${mark}`) !== null)) return no('spent');
  return addNotes({ ...state, says: said.says }, said.notes, said.marks.map(mark => ({ type: 'set', key: `m/${mark}`, value: '1' })));
}

const STEPS = { advance, spend };

export default {
  reduce(state, tx, ctx) {
    const input = tx.payload ?? {};
    if (tx.intent === 'add') {
      const { adds } = ctx.config ?? {};
      if (typeof adds !== 'string' || !ctx.can(adds, tx.author)) return no('not_allowed', 'only who holds the capability `adds` puts in notes without a proof');
      return areHashes(input.notes) && input.notes.length > 0 ? addNotes(state, input.notes) : no('input', '`notes` are 1 to 16 commitments');
    }
    const by = vouching(ctx);
    if (!by.ok) return by;
    if (tx.intent === 'vouch' && by.members !== null) return vouch(state, tx, by, input);
    if (tx.intent !== 'advance' && tx.intent !== 'spend') return no('unknown_command');
    if (by.members !== null) return ask(state, tx, ctx.config, input);
    const run = sealedRun(tx, ctx, input);
    if (!run.ok) return run;
    const next = STEPS[tx.intent](state, run.said);
    return next.ok ? { ...next, result: run.said.says } : next;
  },
  /** `{ notes: from }`: up to 1000 notes from that place on, for the way up to one's own. */
  query: (state, asks) => {
    if (!Number.isSafeInteger(asks?.notes)) return state ?? null;
    return typeof state?.rows !== 'string' ? [] : range(state.rows, { prefix: 'n/', start: noteKey(asks.notes), limit: 1000 }).map(row => row.value);
  },
  describe: () => ({
    commands: [
      { name: 'advance', description: 'Move the state on by a proven run. `proof`: a sealed proof as a blob (`run`, a sealed run without a proof, where members vouch). `says`: the public words it was made for. `run`: the proof of the hidden program\'s run, where the program is hidden.', input: { type: 'object' } },
      { name: 'spend', description: 'Spend notes and make others by a proven run. Nobody sees which were spent.', input: { type: 'object' } },
      { name: 'vouch', description: 'Where the topic goes by its members: say that you ran it too. `author`: whose run waits. `run`: SHA-256 of the journal that came out for you.', input: { type: 'object', required: ['author', 'run'] } },
      { name: 'add', description: 'Put in notes without a proof.', input: { type: 'object', required: ['notes'] } },
    ],
  }),
};
