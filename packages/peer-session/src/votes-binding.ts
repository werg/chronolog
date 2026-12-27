import type { DecidingRules } from '@chronolog/authority'

/** What `chronolog/votes` is bound to, for the domain that a quorum names as `votes` (docs/AUTHORITY_MODEL.md §2.9): each vote's topic, and below it those of its voices. */
export const VOTES_TOPICS = ['decision/*', 'decision/*/*'] as const
/**
 * The binding by which members decide with these rules. Where `decision` has settings of its own, that is the domain that a quorum names as `votes`:
 *
 *     await app.bindTopic({ module: STANDARD_MODULE_IMPORTS['chronolog/votes'], ...votesBinding({ need: [1, 2], of: 'voices', least: [1, 10], voteMs: 7 * DAY }) })
 */
export const votesBinding = (rules: DecidingRules) => ({ topic: VOTES_TOPICS, initialState: null, config: { rules, instanceCommands: ['voice', 'count'] } })
