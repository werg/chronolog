import type { DecidingRule } from '@chronolog/authority'
import { bytesToHex, hexToBytes, concatBytes, sha256Sync } from '@chronolog/canonical'

/** What the program of all votes whose voices stand below `votes` (`Enough.votes`) is bound to: each vote's topic, and below it those of its voices. */
export const votesTopics = (votes: string) => [`${votes}/*`, `${votes}/*/*`] as const
/**
 * The binding by which `chronolog/votes` counts the voices of one way of a rule, `decidingOf` of it. `votes` has settings of its own, or is one name right below `/`: else no command makes topics there (`templateOf`).
 *
 *     await app.bindTopic({ module: STANDARD_MODULE_IMPORTS['chronolog/votes'], ...votesBinding('council', { need: [1, 2], of: 'voices', least: [1, 10], voteMs: 7 * DAY }) })
 */
export const votesBinding = (votes: string, rule: DecidingRule) => ({ topic: votesTopics(votes), initialState: null, config: { rule, instanceCommands: ['voice', 'count'] } })

/** The name of a ballot where its voices stand elsewhere (`Ballot.vote`). */
export const voteOf = (proposalId: string, rule: string): string => bytesToHex(sha256Sync(concatBytes(hexToBytes(proposalId), hexToBytes(rule))))
/** The topic of a vote, and where its state says what came of it: `passed` or `refused`, once and for good. */
export const decisionTopic = (votes: string, vote: string): string => `${votes}/${vote}`
export const outcomePath = (votes: string, vote: string): readonly string[] => ['topic', decisionTopic(votes, vote), 'outcome']
