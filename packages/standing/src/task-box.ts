/**
 * The keys of a standing task and the box of its work (docs/PRIVATE_COMPUTE_PHASE2-4.md §4.1). One key for the task,
 * sealed to each seat; from it one for the work and one for each slot. Each of those is what the content key is in
 * `@chronolog/derivations/runs`, so salt, output and claim of a slot are made there:
 *
 *   const key = taskSlotKey(opened.key, n), salt = runSalt(key)
 *   const output = await sealOutput(key, taskId(task), { output, nodes }), said = saidOf(salt, resultOfRun, units)
 *
 * In a dispute over slot `n` checkers get `taskWorkKey` and `taskSlotKey(…, n)`, and with them no other slot's output.
 * The sealing is a composition of our own of reviewed parts. `specs/crypto/standing_task.pv` says what it holds.
 */
import { concatBytes, equalBytes, hexToBytes, throwHostFault, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { encodeRunWork, MAX_RUN_CONTENT_BYTES, readRunWork, runCommitment, runSalt, type RunWork } from '@chronolog/derivations/runs'
import { ProtocolError } from '@chronolog/protocol'
import { readTask, readTaskDraft, seatsOf, taskDraftId, TaskFormatError, u64be, type StandingTask, type TaskDraft } from './task.js'

export const TASK_BOX_FORMAT = 'chronolog-task-box/v1'

const KEY_BYTES = 32
const NONCE_BYTES = 12
const TAG_BYTES = 16
const BOX_TAG = utf8(`${TASK_BOX_FORMAT}\0`)
const SEAT_BYTES = MLKEM_ENCAPSULATED_KEY_BYTES + KEY_BYTES + TAG_BYTES

function derive(key: Uint8Array, info: Uint8Array): Uint8Array {
  if (key.length !== KEY_BYTES) throw new TypeError('a key has 32 bytes')
  return hkdfSha256(key, new Uint8Array(0), info, KEY_BYTES)
}
/** The key of the work, from that of the task. */
export const taskWorkKey = (key: Uint8Array): Uint8Array => derive(key, utf8('chronolog-task-work/v1'))
/** The key of slot `n`, from that of the task. */
export const taskSlotKey = (key: Uint8Array, n: number): Uint8Array => derive(key, concatBytes(utf8('chronolog-task-slot/v1'), u64be(n)))

/** What a seat's wrap is bound to: the task without its box's name, and the seat. */
const seatAad = (draftId: string, seat: number): Uint8Array => concatBytes(hexToBytes(draftId), Uint8Array.of(seat))
/** The body's own key, made as that of a request's input. */
const bodyKey = (workKey: Uint8Array): Uint8Array => derive(workKey, utf8('chronolog-run-input/v1'))

export interface SealedTaskWork {
  /** The key of the task. It opens the work and every slot; its owner keeps it as long as the task runs. */
  readonly key: Uint8Array
  readonly draft: TaskDraft
  readonly box: Uint8Array
}
/**
 * Seals a work to every seat under a key drawn for this task alone. `runId` is that of `work.record` and `seatKeys` are
 * the ML-KEM-768 keys of executor and standbys in their order. Store `box`, and ask with `standingTask(draft, its reference)`.
 */
export async function sealTaskWork(work: RunWork, runId: string, terms: Omit<TaskDraft, 'base' | 'sealed'>, seatKeys: readonly Uint8Array[]): Promise<SealedTaskWork> {
  const key = globalThis.crypto.getRandomValues(new Uint8Array(KEY_BYTES)), workKey = taskWorkKey(key)
  const draft = readTaskDraft({ ...terms, base: runCommitment(runSalt(workKey), runId), sealed: true })
  if (seatKeys.length !== seatsOf(draft).length) throw new TypeError('one key for each seat')
  const text = encodeRunWork(work), draftId = taskDraftId(draft)
  const overhead = BOX_TAG.length + seatKeys.length * SEAT_BYTES + NONCE_BYTES + TAG_BYTES
  if (text.length + overhead > MAX_RUN_CONTENT_BYTES) throw new TaskFormatError('invalid_task', 'the work is too long to be sealed')
  const wraps: Uint8Array[] = []
  for (const [seat, seatKey] of seatKeys.entries()) {
    const { encapsulatedKey, ciphertext } = await mlkemSealBase(seatKey, key, utf8(TASK_BOX_FORMAT), seatAad(draftId, seat))
    wraps.push(encapsulatedKey, ciphertext)
  }
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_BYTES))
  return { key, draft, box: concatBytes(BOX_TAG, ...wraps, nonce, aes256GcmSealSync(bodyKey(workKey), nonce, hexToBytes(draftId), text)) }
}

/** Where the body of a task's box begins. Refuses what is no box for that many seats. */
function bodyAt(task: StandingTask, box: Uint8Array): number {
  const at = BOX_TAG.length + seatsOf(task).length * SEAT_BYTES
  if (box.length < at + NONCE_BYTES + TAG_BYTES || box.length > MAX_RUN_CONTENT_BYTES || !equalBytes(box.subarray(0, BOX_TAG.length), BOX_TAG)) {
    throw new TaskFormatError('unreadable', 'no box')
  }
  return at
}

export interface OpenedTaskWork {
  /** The key of the task, or null where it is public. */
  readonly key: Uint8Array | null
  readonly work: RunWork
}
/**
 * The work of a task from the content that it names, by who holds `seat` (0 is the executor). Refuses with `unreadable`
 * or `other_run`. `runIdOf` reads the record and gives its id. For a public task the secret key isn't used.
 */
export async function openTaskWork(task: StandingTask, content: Uint8Array, seat: number, secretKey: Uint8Array, runIdOf: (record: unknown) => string): Promise<OpenedTaskWork> {
  const asked = readTask(task)
  if (!Number.isSafeInteger(seat) || seat < 0 || seat >= seatsOf(asked).length) throw new RangeError('the task has no such seat')
  if (!asked.sealed) return { key: null, work: openTaskWorkWith(null, asked, content, runIdOf) }
  bodyAt(asked, content)
  const at = BOX_TAG.length + seat * SEAT_BYTES, wrapAt = at + MLKEM_ENCAPSULATED_KEY_BYTES
  let key: Uint8Array
  try {
    key = await mlkemOpenBase(secretKey, content.subarray(at, wrapAt), content.subarray(wrapAt, at + SEAT_BYTES), utf8(TASK_BOX_FORMAT), seatAad(taskDraftId(asked), seat))
  } catch (error) {
    // Only what the wrap itself brings about. A secret key of the wrong length is the caller's mistake
    if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') throw new TaskFormatError('unreadable', 'the box is not for this key, task and seat')
    throw error
  }
  return { key, work: openTaskWorkWith(taskWorkKey(key), asked, content, runIdOf) }
}

/** The same with `taskWorkKey`: for the owner, and for a checker of one slot. `null` for a public task. */
export function openTaskWorkWith(workKey: Uint8Array | null, task: StandingTask, content: Uint8Array, runIdOf: (record: unknown) => string): RunWork {
  const asked = readTask(task)
  if (asked.sealed !== (workKey !== null)) throw new TypeError('a sealed task is opened with its key, a public one with null')
  let text = content
  if (workKey !== null) {
    const at = bodyAt(asked, content), textAt = at + NONCE_BYTES
    try { text = aes256GcmOpenSync(bodyKey(workKey), content.subarray(at, textAt), hexToBytes(taskDraftId(asked)), content.subarray(textAt)) } catch (error) {
      throwHostFault(error)
      throw new TaskFormatError('unreadable', 'the box does not open', { cause: error })
    }
  }
  let work: RunWork, runId: string
  try {
    work = readRunWork(text)
    runId = runIdOf(work.record)
  } catch (error) {
    throwHostFault(error)
    throw new TaskFormatError('unreadable', 'no work in it', { cause: error })
  }
  // AES-GCM alone lets one ciphertext open to two texts under two keys, and each seat has a wrap of its own. The salt comes
  // from the key that opened this one, so all who get past here have the key and the run that the task was made with.
  if ((workKey === null ? runId : runCommitment(runSalt(workKey), runId)) !== asked.base) throw new TaskFormatError('other_run', 'the work is not that of the task')
  return work
}
