import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import { logTimeKey } from './log-entries.js'
import { LogStoreKeys } from './log-session-storage.js'
import { bytesToHex, nameInKey, type PrincipalId } from '@chronolog/canonical'

/** Where entries, their author-time index and what this service owes as a voter live, beside `LogStoreKeys`. */
export const EntryKeys = {
  /** Entries in storage order (the service's own sequence, an unsigned paging cursor). */
  entries: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/e/`,
  /** Entries by the author time they show (hidden ones by when they could at latest be dated). */
  byTime: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/t/`,
  /** Certificates of a `settled-sequence` domain, by height and batch digest. */
  certificates: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qc/`,
  certificate: (logId: string, domain: string, height: number, digest: string) => `${LogStoreKeys.domain(logId, domain)}/qc/${logTimeKey(height)}-${digest}`,
  /** The certificates of one step at one height (two prove the members' fault). */
  certificateSlot: (logId: string, domain: string, step: string, height: number) => `${LogStoreKeys.domain(logId, domain)}/qs/${step}/${logTimeKey(height)}`,
  /** The certificates that go on from another step's batch, of one step: two prove the fault of whoever orders under it. */
  certificateFirsts: (logId: string, domain: string, step: string) => `${LogStoreKeys.domain(logId, domain)}/qf/${step}`,
  /** `CertificateTip`. */
  certificateTip: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qt`,
  /** The certificates that contradict another one (evidence), by their keys. */
  contested: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qe/`,
  /** An entry that a vote or a certificate names and that isn't here: it is taken whoever wrote it. */
  named: (logId: string, domain: string, id: string) => `${LogStoreKeys.domain(logId, domain)}/nm/${id}`,
  /** Who judges for the domain and wants to hear of entries of keys without a right there (`EntryTaker`), by its id. */
  takers: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/jt/`,
  /** The vote on the authority whose signature stands for this one on another domain (`Vote.signs`), by its copy. */
  signedBy: (logId: string, by: Uint8Array, copy: string) => `${LogStoreKeys.domain(logId, votesDomain(AUTHORITY_DOMAIN))}/sb/${bytesToHex(by)}/${copy}`,
  duty: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/duty`,
  deadlines: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/deadlines`,
  /** The logs that owe a vote with no further write, and when (service clock): a service that starts wakes just these. */
  owed: 'vote-owed/',
  nextVote: (logId: string) => `vote-owed/${logId}`,
  /** The logs that go by this one's authority (docs/SHOWN.md §1), by their ids; the latest root of it that each signer signed; and those whose followers are owed news. */
  followers: (logId: string) => `followers/${logId}/`,
  signedRights: (logId: string) => `${LogStoreKeys.log(logId)}rights/`,
  newsOwed: 'news-owed/',
  /** What waits for this service's word on who signs (`CountedDays`). */
  counted: (logId: string) => `${LogStoreKeys.log(logId)}signers-counted`,
  checkpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cp/${nameInKey(domain)}`,
  /** What each signer offers as the domain's checkpoint, by its id, until enough of them signed the same. */
  /** Set while the domain's current checkpoint may still hold what the log withdrew or hid since: its bundle goes with the next one. */
  outdatedCheckpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cpo/${nameInKey(domain)}`,
  pruned: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}pruned/${nameInKey(domain)}`,
  /** The latest sign-in a guest's accepted facts carried (`SignedInGuest`), by signer: who may use signals as a signed-in guest. */
  signedInGuest: (logId: string, signerHex: PrincipalId) => `${LogStoreKeys.log(logId)}sg/${signerHex}`,
} as const
