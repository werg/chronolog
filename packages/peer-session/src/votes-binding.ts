import type { DecidingRules } from '@chronolog/authority'

/** What `chronolog/votes` is bound to, for the domain that a quorum names as `votes` (docs/AUTHORITY_MODEL.md §2.9). */
export const VOTES_TOPICS = ['decision/*', 'voices/*/*'] as const
/**
 * The binding by which members decide with these rules, in the domain that a quorum names as `votes`:
 *
 *     await app.bindTopic({ domain: 'votes', module: STANDARD_MODULE_IMPORTS['chronolog/votes'], ...votesBinding({ need: [1, 2], of: 'voices', least: [1, 10], voteMs: 7 * DAY }) })
 */
export const votesBinding = (rules: DecidingRules) => ({ topic: VOTES_TOPICS, initialState: null, config: { rules, instanceCommands: ['voice', 'count'] } })
