/** The live-signal topic page-log WebRTC signalling uses (the rendezvous: always through the relay). */
export const LOG_RTC_SIGNAL_TOPIC = 'rtc'
/** The reserved presence topic. */
export const LOG_PRESENCE_TOPIC = 'chronolog:presence'
/** The topic under which the relay hands out votes by tag (tag-mail.ts). */
export const LOG_VOTES_TOPIC = 'chronolog:votes'
/** Its sender waits for claims of what the others ran (`claims-needed.ts`). It says nothing else, and nobody has to do anything about it. */
export const LOG_CLAIMS_TOPIC = 'chronolog:claims'
/** Writes that are still open (log-drafts.ts), sealed for the readers of their domain. */
export const LOG_DRAFTS_TOPIC = 'chronolog:drafts'
/** Topics under this prefix are the fabric's own: applications cannot send on them. */
export const LOG_RESERVED_TOPIC_PREFIX = 'chronolog:'
/** Joining this topic receives every topic. */
export const LOG_ALL_TOPICS = '*'
export const DEFAULT_SIGNAL_TTL_MS = 30_000
export const DEFAULT_PRESENCE_TTL_MS = 30_000

/** How long presence waits for a burst of link changes to settle before it republishes them. The first link is told almost at once. */
export const PRESENCE_LINKS_COALESCE_MS = 300
export const MAX_PRESENCE_STATE_BYTES = 1024
