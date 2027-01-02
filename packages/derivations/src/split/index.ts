/**
 * Runs that three named seats do on shares of hidden inputs, so that none of them sees one (docs/PRIVATE_COMPUTE_PHASE2-4.md §5). If at most one of them lies, nobody learns an input, and the
 * asker gets the right output or none. Once two seats agreed on it nobody can keep it back: any two of the three sealed outputs open.
 *
 * Who was asked, what was dealt and that an attempt is done stands in a log, in the program `groups` (§6.6), and nothing goes to the asker before it does.
 *
 *   request.ts    what is asked, and the ids that follow from it
 *   dealing.ts    an owner's inputs for the three seats
 *   seat.ts       a seat: what it does next is step.ts, what it says frame.ts and pairs.ts, what it keeps journal.ts
 *   carrier.ts    how frames get from seat to seat
 *   engine.ts     the computing itself, here or in a worker
 *   output.ts     the outputs, sealed for the asker, and how they are read from any two of them
 *   reasons.ts    why a seat doesn't go on, in the log's words
 */
export { SplitFormatError, type Id, type SplitFormatCode } from './form.js'
export { circuitShape, type CircuitOutput, type CircuitShape } from './circuit.js'
export { parseSplitRequest, readSplitRequest, splitContext, splitDoneLeaf, splitDraftId, splitRequest, splitRequestId, splitRequestText, type SplitDraft, type SplitRequest, type SplitRun } from './request.js'
export { dealingNames, openDealing, sealDealing, type DealingFor, type HeldParts, type SplitPart } from './dealing.js'
export { linkWay, SeatWays, streamWay, type SeatWay, type SplitCarrier } from './carrier.js'
export { splitEngine, workerEngine, type EngineSaid, type EngineStart, type EngineWorker, type SplitCost, type SplitEngine } from './engine.js'
export type { SplitStore } from './journal.js'
export { openSplitOutput, type SplitOpened } from './output.js'
export { reasonOf, SPLIT_REASONS, type SplitReason, type SplitStop } from './reasons.js'
export { forgetSplitSeat, giveSplitOutput, seatEntry, takeSplitSeat, type KeptSeat, type SplitEnd, type SplitSeat, type SplitSeatOptions } from './seat.js'
