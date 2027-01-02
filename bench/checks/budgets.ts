/**
 * Counter budgets of `bench/checks` (`pnpm bench:check`). Each entry is a ceiling a measured
 * counter must not exceed; a regression fails the check. Set on 2026-12-13 from the measured values
 * (docs/PERFORMANCE.md, "2026-12-13 Track Q findings") with headroom for background timers: counts
 * at 1.25x + 1, bytes at 1.2x. A zero means the operation must not do that at all (a local write
 * makes no request and verifies nothing). Lower a budget when an improvement lands.
 */
export const BUDGET = {
  /**
   * One opening of a log this device has, whatever its length (`saved-log.check.ts`; 2026-12-23, states in parts). Before, a private log of 800 entries
   * read 2,524 rows and 14.3 MB, and wrote 1,653 times.
   */
  savedLog: { rows: 238, readBytes: 985_000, verifies: 0, reduces: 0, written: 0 },
  /**
   * Per operation (`op-costs.check.ts`); upload and receipt counters are per fact carried.
   * `noticeTags` (2026-12-14, exact): change-notice tags (`noticeTag`, one SHA-256 block each), one
   * by the service per entry it stores and one by each device per entry it first takes, never one
   * per notice heard.
   */
  opCosts: {
    authorPublic: { signs: 2.25, verifiesDeployed: 0, verifyRequests: 0, requests: 0, serviceStoreReads: 0, signedBytes: 100, wireSent: 0, wireReceived: 0, linkBytes: 0, noticeTags: 1 },
    uploadPublic: { signs: 1.31, verifiesDeployed: 2.56, verifyRequests: 2.56, requests: 2.25, serviceStoreReads: 4.12, signedBytes: 100, wireSent: 8800, wireReceived: 700, linkBytes: 0, noticeTags: 1 },
    receivePublicViaService: { signs: 1.62, verifiesDeployed: 2.25, verifyRequests: 2.25, requests: 1.62, serviceStoreReads: 2.25, signedBytes: 100, wireSent: 200, wireReceived: 6500, linkBytes: 0, noticeTags: 1 },
    authorPrivate: { signs: 2.25, verifiesDeployed: 0, verifyRequests: 0, requests: 0, serviceStoreReads: 0, signedBytes: 100, wireSent: 0, wireReceived: 0, linkBytes: 0, noticeTags: 1 },
    uploadPrivate: { signs: 2.56, verifiesDeployed: 2.56, verifyRequests: 2.88, requests: 2.25, serviceStoreReads: 3.81, signedBytes: 100, wireSent: 11600, wireReceived: 6600, linkBytes: 0, noticeTags: 1 },
    receivePrivateViaService: { signs: 1.31, verifiesDeployed: 3.19, verifyRequests: 3.19, requests: 2.25, serviceStoreReads: 2.88, signedBytes: 100, wireSent: 4300, wireReceived: 7900, linkBytes: 0, noticeTags: 1.5 },
    // Relayed frames name a listed author by key id (2026-12-14): 2,172 and 2,099 signed bytes before
    presenceUpdate: { signs: 2.25, verifiesDeployed: 3.5, verifyRequests: 4.75, requests: 2.25, serviceStoreReads: 0, signedBytes: 310, wireSent: 8900, wireReceived: 100, linkBytes: 0, noticeTags: 0 },
    signalFrame: { signs: 2.25, verifiesDeployed: 3.5, verifyRequests: 4.75, requests: 2.25, serviceStoreReads: 0, signedBytes: 220, wireSent: 8800, wireReceived: 100, linkBytes: 0, noticeTags: 0 },
    // A signal frame addressed to one member (2026-12-14): the recipient goes up the signal stream as
    // its key id. 8,704 bytes up per frame with the whole key, 4,864 after
    signalFrameAddressed: { signs: 1.25, verifiesDeployed: 2.5, relayedBytes: 5_000, pushedBytes: 5_200, noticeTags: 0 },
    // An admission costs the same at 5 and at 50 members (was 30.5 and 164.5 verification requests)
    admitMember: { signs: 2.25, verifiesDeployed: 3.5, verifyRequests: 3.5, requests: 2.25, serviceStoreReads: 6, signedBytes: 100, wireSent: 6600, wireReceived: 700, linkBytes: 0, noticeTags: 2 },
    admitMemberAt50: { signs: 2.25, verifiesDeployed: 3.5, verifyRequests: 3.5, requests: 2.25, serviceStoreReads: 6, signedBytes: 100, wireSent: 6600, wireReceived: 700, linkBytes: 0, noticeTags: 2 },
    // A burst of N writes in one turn, uploaded and received by a reader (2026-12-14, batch-signed
    // facts): one root signature and one verification for the burst, besides the requests' two.
    // Signed one by one, N = 8 took 10 signs and 18 verifications; N = 64 took 66 and 130. A
    // fact's proof adds 30 to 210 bytes on the wire.
    writeBurst1: { signs: 3, verifiesDeployed: 4, wireSent: 31_500, wireReceived: 23_500 },
    writeBurst8: { signs: 3, verifiesDeployed: 4, wireSent: 66_500, wireReceived: 131_500 },
    writeBurst64: { signs: 3, verifiesDeployed: 4, wireSent: 354_000, wireReceived: 1_020_000 },
    // An unchanged presence refresh through the relay, three members refreshing (2026-12-14, hash
    // chains): unsigned ticks, 0 signs and 0 verifications measured; the slack allows one re-anchor.
    // Before, each refresh was a signed frame: 2.5 signs, 608 signed bytes, 4.75 verifications.
    presenceRefresh: { signs: 0.5, verifiesDeployed: 1, verifyRequests: 1.5, requests: 0, serviceStoreReads: 0, signedBytes: 160, wireSent: 0, wireReceived: 0, linkBytes: 0, noticeTags: 0 },
    // A key the link carried goes as its id after (2026-12-14): 22,879 and 12,987 link bytes before.
    // Exact (2026-12-14): each write is measured settled (no frame left to send on either end when
    // it starts or ends), a member sends no fact or vote back over the link it came by and a
    // signer none of its own votes, and the gate is the fact lane's bytes (`dataLaneBytes`;
    // presence and signals go on the live lane, reported in `linkLanes`): one fact frame and one
    // small frame, 4,856 and 4,861 bytes in every run. Before, `linkBytes` of an unsettled window
    // measured 9.7k to 25k (echoed facts and votes, the last window's votes, presence),
    // gated at 16,500 and 11,700.
    // Store reads (2026-12-24): 4 each, the entry's three rows and the pull of it. What a voting service owes it looks up once for all writes of `quietMs`.
    receivePublicViaPeer: { signs: 2.25, verifiesDeployed: 4.12, verifyRequests: 6, requests: 9.75, serviceStoreReads: 6, signedBytes: 100, wireSent: 26600, wireReceived: 10300, dataLaneBytes: 4856, noticeTags: 3 },
    // Over a link (2026-12-14, link keys): unsigned link frames sealed under the link's ML-KEM key.
    // Before, each was one signed frame: 1 sign, 1 verification, 5,502 and 5,411 link bytes.
    presenceUpdateViaLink: { signs: 0, verifiesDeployed: 0, verifyRequests: 0, requests: 0, serviceStoreReads: 0, signedBytes: 0, wireSent: 0, wireReceived: 0, linkBytes: 240, noticeTags: 0 },
    signalFrameViaLink: { signs: 0, verifiesDeployed: 0, verifyRequests: 0, requests: 0, serviceStoreReads: 0, signedBytes: 0, wireSent: 0, wireReceived: 0, linkBytes: 135, noticeTags: 0 },
    receivePublicViaPeerOnly: { signs: 2.25, verifiesDeployed: 3.81, verifyRequests: 4.75, requests: 7.25, serviceStoreReads: 6, signedBytes: 100, wireSent: 16500, wireReceived: 1000, dataLaneBytes: 4861, noticeTags: 3 },
  } as Record<string, Record<string, number>>,
  /**
   * Ten keystrokes into a program with the quiet after them, in all (`op-costs.check.ts`; 2026-12-27): `computed` while somebody else is online who runs them too, `alone` with nobody there. Counts are exact, bytes are 48,430 and
   * 88,894 with a fifth on top. Where each run was claimed on its own there were 20 entries.
   */
  keystrokes: {
    computed: { entries: 10, claims: 0, entriesSigned: 10, handedIn: 10, bytesHandedIn: 58_000 },
    alone: { entries: 11, claims: 1, entriesSigned: 11, handedIn: 11, bytesHandedIn: 107_000 },
  },
  /**
   * A device the service does not answer joining from a linked peer's checkpoint
   * (`cold-join.check.ts`): per tail fact, and the claims checked. Set 2026-12-14 from the design
   * (a tail fact folds provisionally, then final: 2; checked once: 1) with the usual headroom;
   * replaying the genesis instead is ~FACTS / TAIL times these.
   */
  coldJoin: {
    peersOnly: { reducesPerTailFact: 2.5, factVerifiesPerTailFact: 1.25, claimVerifies: 1 } as Record<string, number>,
  },
  /**
   * Per page size: per member-minute ceilings, idle and active (`server-load.check.ts`, mesh on). Active is a quarter of an hour (2026-12-24): a write is final
   * a second after it now, so its votes and the checkpoints fall into the minutes measured. Before, five minutes were measured and the votes came ten minutes
   * later. With 6 members, over an hour each way: 3.08 -> 1.25 requests, 13.4 -> 7.9 store reads, 7.4 -> 4.8 writes, 31.6 -> 25.4 kB.
   */
  serverLoad: {
    '2': {
      idle: { requestsPerMemberMinute: 0, storeReadsPerMemberMinute: 0, linkFramesPerMemberMinute: 8 },
      active: { requestsPerMemberMinute: 4.75, storeReadsPerMemberMinute: 17.3, wireBytesPerMemberMinute: 41_000, linkFramesPerMemberMinute: 15 },
    },
    // Idle link frames were 150 a member-minute before frames stopped being forwarded inside a full mesh
    '6': {
      idle: { requestsPerMemberMinute: 0, storeReadsPerMemberMinute: 0, linkFramesPerMemberMinute: 40 },
      active: { requestsPerMemberMinute: 1.75, storeReadsPerMemberMinute: 8.1, wireBytesPerMemberMinute: 30_500, linkFramesPerMemberMinute: 75 },
    },
    '12': {
      idle: { requestsPerMemberMinute: 0, storeReadsPerMemberMinute: 0, linkFramesPerMemberMinute: 260 },
      active: { requestsPerMemberMinute: 1.1, storeReadsPerMemberMinute: 5.6, wireBytesPerMemberMinute: 27_000, linkFramesPerMemberMinute: 340 },
    },
  } as Record<string, { readonly idle: Record<string, number>; readonly active: Record<string, number> }>,
  /**
   * A reader's device opening a page (`page-log.check.ts`, default sizes: 24 and 48 facts before the
   * checkpoint, 6 after). Set on 2026-12-14 from the measured values (cold join: 6 reducer calls,
   * 19 signature verifications, votes among them, 6 requests, the same at both sizes; warm open: none of
   * them) at 1.25x + 1. Each tail fact is folded exactly once, and a warm open of an unchanged log
   * folds and verifies nothing and asks the service nothing. The two wall times are coarse ceilings
   * (measured 70-80 ms cold, 15 ms warm), against order-of-magnitude regressions only.
   */
  pageLog: {
    coldJoin: { reducesPerTailFact: 1, verifies: 21, requests: 6 },
    coldRead: { readMs: 3_000, requests: 8.5 },
    warmOpen: { reduces: 0, verifies: 0, requests: 0, reopenMs: 2_000 },
    // A device that comes back after 26 and after 64 entries, and six more behind a new checkpoint (2026-12-24)
    backFew: { reduces: 32, verifies: 46, requests: 4.75, ms: 3_000 },
    backMany: { reduces: 6, verifies: 13.5, requests: 4.75, ms: 3_000 },
  } as Record<string, Record<string, number>>,
  /**
   * Code a page starts with, gzip bytes (`page-size.check.ts`), and with what its worker loads until a
   * session is open. Set 2026-12-24 from the measured size plus 3%. Room for something new comes from
   * loading it when it is used, not from a higher limit. The one exception, 2026-12-28: the module that
   * judges rights (74 KB) is asked before the first entry is read, so `worker` and `open` are the size with it plus 1%. The same day
   * the connections' code left the tab's first script, and `tab` came down. CI's gzip gives some 200 bytes more than a Node with the system's zlib. That module
   * grew by 1.3 KB with quorum keyrings (2026-12-28), and `worker` and `open` with it. Faster starts
   * (2026-12-29: builds a device keeps for itself, bytes passed on without copies) left 0.6 KB that every page
   * runs, after the batching of its process workers moved to where the workers are; 1 KB more for that.
   * The browser's store writing what comes together in packs (2026-12-29: about three times as fast) is 1.1 KB
   * that every page runs, for `worker` and `open`: 1 KB more for that.
   * Protocol 10 SQLite builtin carry, runtime hardening, and 0.22.0 laws/`zk_verify`/`batch-binding` additions
   * (2026-12-31) brought `worker` to 742.7 KB and `open` to 803.2 KB gzipped (+1.3 KB / +1.8 KB CI headroom).
   * Powers (2027-01-02: one primitive for who may do what, with loans, rules and narrowed powers) made the rights
   * module 75 KB to 116 KB gzipped, shrunk from 180 KB (rust/core/rights/src/small.rs), and added the code that
   * speaks to it: `worker` 742.7 KB to 831.7 KB, `open` 803.2 KB to 893.6 KB. Budgets at that plus 1%.
   */
  pageSize: { tab: 33_600, worker: 840_100, open: 902_600 },
} as const
