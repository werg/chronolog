/**
 * Runs that seats do on shares of hidden inputs, so that none of them sees one (docs/PRIVATE_COMPUTE_PHASE2-4.md §5). Among three named seats, if at most one of them lies, nobody learns an input, and the
 * asker gets the right output or none. Once two seats agreed on it nobody can keep it back: any two of the three sealed outputs open. In a drawn group (§6) that holds for `c` liars among the `2c + 1` who compute, and the
 * output that any one of them gives opens once `c + 1` agreed on it.
 *
 * Who was asked, what was dealt and that an attempt is done stands in a log, in the program `groups` (§6.6), and nothing goes to the asker before it does.
 *
 *   request.ts    what is asked, and the ids that follow from it
 *   offers.ts     what to ask a drawn group to withstand, so that it says nothing of who asks
 *   dealing.ts    an owner's inputs for the three seats
 *   drawn.ts      an asker's inputs for a drawn group, and its outputs
 *   naming.ts     what the seats of a drawn group say after a run that failed, so that the next try goes on without who lied or went away
 *   seat.ts       a seat: what it does next is step.ts, what it says frame.ts and pairs.ts, what it keeps journal.ts
 *   carrier.ts    how frames get from seat to seat
 *   engine.ts     the computing itself, here or in a worker
 *   output.ts     the outputs of three, sealed for the asker, and how they are read from any two of them
 *   reasons.ts    why a seat doesn't go on, in the log's words
 *   names.ts      what somebody proves who stands or asks without saying who they are
 */
export { SplitFormatError, type Id, type SplitFormatCode } from './form.js'
export { circuitShape, type CircuitOutput, type CircuitShape } from './circuit.js'
export { computing, parseSplitRequest, readSplitRequest, splitContext, splitDoneLeaf, splitDraftId, splitRequest, splitRequestId, splitRequestText, type DrawnSeats, type SplitDraft, type SplitRequest, type SplitRun } from './request.js'
export { dealingNames, openDealing, sealDealing, type DealingFor, type HeldParts, type SplitPart } from './dealing.js'
export { type Asking, askingFor, type Wanted } from './offers.js'
export { openGroupOutput, sealGroupDealing } from './drawn.js'
export { linkWay, SeatWays, streamWay, type SeatWay, type SplitCarrier } from './carrier.js'
export { splitEngine, workerEngine, type EngineDeal, type EngineGroup, type EngineSaid, type EngineStart, type EngineTold, type EngineTrial, type EngineVerdict, type EngineWorker, type SplitCost, type SplitEngine } from './engine.js'
export type { SplitStore } from './journal.js'
export { askClaim, PASSES_A_DAY, seasonEnd, standClaim, type NamedEntry, type NamePlace, type SeatClaim } from './names.js'
export { nextOfTry, stoppedAt, type GroupTry, type TryEntry, type TryMove, type TrySeat } from './naming.js'
export { openSplitOutput, type SplitOpened } from './output.js'
export { reasonOf, SPLIT_REASONS, type SplitReason, type SplitStop } from './reasons.js'
export { forgetSplitSeat, giveSplitOutput, seatEntry, takeSplitSeat, type DrawnEntry, type KeptSeat, type SplitEnd, type SplitSeat, type SplitSeatOptions } from './seat.js'
