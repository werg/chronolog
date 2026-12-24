/**
 * `@chronolog/peer-session/committee`: for a device that orders a log's entries, alone or as a member of a `bft-qc` or
 * `crash-quorum` committee (docs/CONSENSUS_ENGINES.md): its seat, and the journal of what its key signed. The driver
 * loads when it takes the seat. An app that orders nothing loads none of this.
 */
export { ProtocolStepJournal, type LastSigned, type SigningPlace } from '@chronolog/materializer/protocol-step-journal'
export { joinCommittee, createCommitteeEngine, type CommitteeKind, type CommitteeMember, type CommitteeMemberOptions } from './sequence-member.js'
export type { AppStateMismatch, CommitteeClock, CommitteeTiming, CommitteeWaiting, MemberEquivocation, SequenceCommitteeStatus } from './sequence-committee.js'
