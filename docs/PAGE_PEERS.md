# Peer-to-peer page logs

A page log (`LogApplicationSession`) can carry its facts and signals directly between members. Each member device links a bounded set of other members over WebRTC and runs three things over each link: the fact protocol, signed signals, and presence. The log service still notarizes facts, decides finality and relays what no link reaches. It is never trusted with anything a member can check.

This page describes the API, the wire formats, what each party is trusted with, and what a page must call.

## Turning it on

```ts
const app = await LogApplicationSession.open({
  genesis, identity, host, store,
  peers: {
    ice: () => fetchIce(),           // the page's ICE input: an RTCConfiguration, or a function returning one per dial
    // createPeerConnection,         // Node (werift) or a test network; default: globalThis.RTCPeerConnection
    // endpoint,                     // a session in a Worker: the Worker's end of the page channel
    // timeoutMs: 30_000, retry: { baseMs: 1_000, maxMs: 60_000 }, lingerMs: 10_000,
  },
  presence: { ttlMs: 30_000 },       // optional
})
```

**ICE is the page's input.** Chronolog chooses no STUN or TURN server. `peers.ice` is an `RTCConfiguration` (ICE servers and transport policy) or a function that returns one, possibly asynchronously. A function is called for every dial, for the first one as soon as presence shows a member to link, so it can fetch short-lived TURN credentials from the host and cache them until they expire. `app.peers.setIce(ice)` replaces the input for later dials; open links keep theirs. Without `ice`, a link gathers host candidates only and connects only devices that reach each other directly. Calls opened with `app.peers.connect` use the same input, so their media links get the same STUN and TURN servers.

The mesh is a file of its own, asked for as the session opens, beside its other parts, and nothing waits for it. Until it is there `list()` is empty, and `connect`, `attach` and `settled` wait.

Without `peers` the session runs as before: facts come from the service, signals go through its relay. `app.signals` and `app.presence` work either way.

A session in a browser Worker has no `RTCPeerConnection`. Pass `peers: { endpoint, ice }`, with the Worker's end of a `MessageChannel` (or another `ApplicationWorkerEndpoint`). The page serves the other end with `serveWorkerWebRtcConnections(port)`. Links are then opened with `connectWorkerLogPeer`: the Worker signs and signals, and the page holds the connection, its tracks and its data channels. The configuration the Worker's `ice` gives reaches the page with each connection. The signing key never leaves the Worker.

## `app.peers`

| Member | Meaning |
| --- | --- |
| `enabled` | Whether the session runs the mesh (`peers` option) |
| `list()` | Linked peers: `{ peer, since, reasons, facts }`. `reasons` holds `neighbour`, `group:<topic>`, `requested` or `accepted`; `facts` holds the link's fact-protocol counters |
| `onChange(listener)` | Called with the list whenever a link opens or closes or its reasons change |
| `connection(peer, session?)` | The open link (to that session of `peer`, else to the one linked longest): a `LogPeerConnection` (its `session` carries `app:*` streams and media) or, in a Worker, a `WorkerLogPeerConnection` |
| `connect(peer, { signal, session })` | Link `peer` beside the neighbourhood until `signal` aborts, for example the members of a call. With `session`, only that session of `peer` (the tab in the call, as its presence member names it); without, each of its online sessions. Both members ask for each other. Resolves once the link is open (its `peerSession` names the session) |
| `settled()` | Resolves once every link's fact exchange is idle |
| `diagnostics()` | `{ dials, answered, failed }`: dials this device started, dials in answer to a peer's hello, dials that failed |
| `setIce(ice)` | Replace the ICE input for the dials from now on (renewed TURN credentials) |

**Who is linked.** Discovery comes from presence. Each device links its ring neighbourhood among the online readers, ordered by key (`wantedNeighbours`). It takes ring neighbours at geometric distances in both directions, at most 8. While there are at most nine online readers, every pair is linked. For each topic the device joined it adds the same neighbourhood among that topic's members (at most 8), then the peers asked for with `connect`. At most 16 links are held. The relation is symmetric for a shared view of presence, so both ends dial each other.

**Dialing.** Up to six dials run at once, nearest ring neighbours first. A failed dial waits a jittered, doubling delay before it is retried. A closed link is redialled while it is still wanted. A link to a peer that is no longer a reader closes at once. A link the neighbourhood no longer wants closes after `lingerMs`. A link the peer dialed waits three times as long, since the peer normally closes it first. A device answers a peer's rendezvous hello when the peer is a reader and it has room. A peer that sends invalid facts, or breaks the protocol, loses its link and is held back for the backoff of five failed dials (about 32 s at the defaults), whichever end dialed.

## `app.signals`

| Member | Meaning |
| --- | --- |
| `send(topic, payload, { to?, ttlMs?, signal? })` | Sign and send. `to` addresses one device. Without it the frame goes to the topic's group |
| `subscribe({ topics?, signal? })` | Signals of the topics (every application topic when omitted). Subscribing joins the topics |
| `join(topic)` | Join a topic's group (counted). Returns the leave |
| `leave(topic)` | Leave once |
| `joined()` | Topics joined |
| `delivery` | `peers` with the mesh, else `relay` |
| `diagnostics()` | Counters: sent, delivered (`viaPeer`, `viaRelay`, `viaTab`), rendezvous, forwarded, relayed, and drops by reason |

Topics are groups. A frame without `to` goes only to the members that joined its topic. It is sent over links to the members that are linked, forwarded once by each linked member to its own linked members of the group (except those whose presence lists a link to the frame's author or to the member it came from: they hear it from them), and relayed by the service, addressed, to the members no link reaches (at most 16; otherwise one broadcast). Before presence is known, or with no links, an application frame goes through the relay. An addressed frame goes over the link to its recipient, else through the relay, and is never forwarded. The `rtc` rendezvous always goes through the relay. Topics starting with `chronolog:` are reserved.

## `app.presence`

| Member | Meaning |
| --- | --- |
| `set(state)` | Publish this device's state: JSON of at most 1 KiB (`MAX_PRESENCE_STATE_BYTES`), or null |
| `state` | This device's state as last set |
| `start()` | Publish without a state |
| `list()` / `online()` / `get(device)` | The latest unexpired entry per device, this session's own left out: `{ device, online, state, topics, links, issuedAtMs, expiresAtMs }`. This device has an entry too while another of its tabs publishes presence |
| `onChange(listener)` | Called when an entry arrives, changes or expires |
| `ttlMs` | Lifetime of a published entry |

Presence is one frame per device on the reserved topic `chronolog:presence` (signed, or a link frame when every online member is linked directly; see the wire formats): online, the state, the topics joined and digests of the device's links. It lives `ttlMs` and is republished every third of it, at once when the joins or state change, and when the links change once they have settled for `PRESENCE_LINKS_COALESCE_MS` (0.3 s; the first link is told almost at once): a forming mesh opens several links within seconds, and each presence frame reaches every member. The latest entry per session wins, by issue time and sequence. A link sends its current set of frames when it opens. Entries expire by TTL. A closing session publishes a short-lived offline entry. The mesh uses presence to find online readers. The signal router uses the declared links to find members no link reaches. There are no other heartbeats.

A device can run several sessions at once: browser tabs of one profile, or CLI processes of one workspace, each with its own Worker, connections and signal session (`app.signals.session`, signed into every frame) under the device's one key. The fabric's members are sessions, not devices. `presence.list()`, `online()` and `get(device)` show one entry per device, merged over its sessions (online while any is; the topics and links of its online sessions); `presence.members()` lists the sessions. The mesh orders sessions in its ring and links each one; a rendezvous hello names the session it dials (`peerSession` in the `v: 4` message; without it, any session may answer). A link digest is the first 16 hex characters of SHA-256 of the key and session, and a session counts as reached only through a link to it. The relay hands a frame addressed to a device to each of its sessions, so a session no link reaches gets it there. A device's own sessions never link each other: the relay never hands a device its own frames, so they could not meet.

**Hash chains.** A signed presence frame anchors a hash chain: `[head, steps, stepMs]` before its signature, with `head = H^steps(seed)` and `H(x) = SHA-256('chronolog/presence-chain/v1' ‖ x)`. The step is the refresh interval. The chain has as many steps as fit between the presence's `ttlMs` and a frame's 120-second limit, at most 64 (9 at the default 30 s). The frame lives for its steps, but its presence alone lasts `ttlMs`. A refresh that changes nothing reveals the next step instead of signing again, as an unsigned tick of about 180 bytes: `[3, 'chronolog/log-presence-tick/v1', logId, author key id, session, step, value]`. It takes the routes a signed presence frame takes (links, forwarders, and the relay while a member is out of reach). A receiver checks a tick by hashing it back to the newest step it holds. A lost tick costs nothing and an older one is stale. The tick extends the session's presence to `ttlMs` after the step's time. A tick due more than the 30-second clock skew ahead, past the chain, or that does not hash back is forged. One for a chain the receiver never saw is dropped. A tick proves liveness only: a change of state, topics or links is signed again and starts a new chain, and so is an answer to a newcomer, who needs an anchor it can check. A link's presence snapshot carries each chain's anchor with its newest tick. The service relay takes a tick only for a chain whose anchor it relayed, at a later step, due within the request freshness window, that hashes back. Otherwise it answers `SIGNAL_CHAIN_UNKNOWN` (it restarted, or the anchor expired), and the sender anchors a new chain at its next refresh.

**Tabs on one machine.** The relay never hands a device its own frames, and its sessions never link each other, so a device's tabs reach each other another way: a `BroadcastChannel` on the machine named `chronolog-signals:<logId>:<SHA-256 of the device key>` (`LogSignalSiblings`; a session's own posts do not reach it). Each session posts there its own application and presence frames, and those addressed to its own device. A session takes a sibling's frame like any other: the signature, expiry, replay and authority checks are the same, and the signal arrives with `via: 'tab'`. It never forwards such a frame to its links, since the sibling sent it to its own links and the relay already. A link frame authenticates nothing on the channel, so what went to the links alone, unsigned, reaches the siblings signed: a session signs such a frame for them only once it has heard a sibling there, and a device with one tab signs nothing for the channel. Presence ticks go to the siblings as they go to links, and a sibling checks them against the chain the anchoring frame it took named. A newly opened session asks its siblings for their presence, and each answers with frames it can check (its chain's anchor and newest tick, or its last signed presence frame, or a presence published again and signed for them), so a new tab shows the others at once. Nothing on the channel leaves the machine, and nothing is stored. Without a `BroadcastChannel` (or with `presence: { siblings: null }`) a device's sessions do not hear each other's signals. A Node process's threads share one channel, and separate processes do not.

A device's own presence frame goes through the relay only when it announces itself (its first frame in a session, and again when its relay stream comes back after a drop) or while an online member is out of every link's reach. A member that hears, through the relay, a device new to it (or newly online, or in a new session) answers with its own presence at once. So a newcomer learns of the members at once, and a member alone, or one linked to everyone online, sends the relay nothing between.

## Wire formats

**Lanes.** Each WebRTC link has three negotiated data channels. Id 0 `chronolog.reliable` carries in-band renegotiation only. Id 1 `chronolog.live` is unordered with no retransmits and carries signal frames (at most 16 KiB each). Id 2 `chronolog.data` is reliable and ordered and carries the fact protocol (frames up to 1 MiB). In a Worker, each lane is relayed to the page separately (`workerRtcLanes`). An application's `app:*` streams carry messages of up to 1 MiB (`MAX_APP_STREAM_MESSAGE_BYTES`), text or bytes, each sent as packets of at most 16 KiB (`APP_STREAM_PACKET_BYTES`: a 9-byte header naming the message, the packet and the packet count), so they reach a peer whose SCTP max-message-size is 256 KiB or 64 KiB. The receiver puts a message together from its packets in any order; on an unordered or partially reliable stream a message that loses a packet is dropped, never delivered in part, and at most four unfinished messages are kept.

**Link key** (`log-link.ts`, named `chronolog/link/` and the protocol number). DTLS is classical and a TURN server sees its ciphertext, so every frame on every lane, and on every `app:*` stream, is also an AES-256-GCM record under a post-quantum key of the link's own. The signed offer carries a fresh ML-KEM-768 encapsulation key (1,184 B) and the signed answer the ciphertext to it (1,088 B). Both ends derive the link secret as HKDF-SHA256 of the shared secret, salted with SHA-256 of the transcript: the log, both devices' key digests, both signal sessions, both attempt nonces, both SDPs (with the DTLS fingerprints) and the two KEM messages. Each lane and direction gets its own key from it, and the secret is erased once the lanes have their keys. A record is `[1, epoch u32, seq u32] ‖ AES-GCM(plaintext)`, with 25 bytes of overhead. The nonce is the epoch and sequence, and the AAD is the header. The ordered lanes take exactly the next sequence. The live lane, and unordered streams, take any record not seen within a 1,024-record window, and ordered streams take only later ones. A sender moves to `HKDF(key, 'rekey')` and erases the old key after 2²⁴ records or 16 GiB, and a receiver follows. An `app:*` stream's records name a random 8-byte stream instance that is mixed into its key, so two streams of one label never share a key. A receiver keeps to the first instance it hears. In a Worker the page gets only the keys of the `app` and `media` lanes (`streamKeys` and `mediaKeys` in its `authenticated` message). There is no fallback: an offer or answer without its KEM part is refused (`LINK_KEM_MISSING`), and no link opens without the key. A record that fails authentication or arrives out of order closes an ordered lane, and is dropped on the live lane.

**Media** (`media-frames.ts`, `media-seal.ts`). Each encoded audio and video frame is an AES-256-GCM record under keys from the link's `media` lane, inside DTLS-SRTP. Every sender has its own key, derived with HKDF from the lane's key of its direction, the kind and a random 8-byte instance. A receiver takes each record once, within a 1,024-record window, and only those of the first sender it heard.

- *New keys.* A sender moves to the next key, from which the last can't be had, after 2²⁴ frames and whenever the log's authority changes. Media ends at once when the peer is no longer admitted. Links are pairwise, so a removed member never held the keys of another link.
- *No fallback.* The transforms are on a track's sender and receiver before the application has the track. A track that can't be sealed is not sent or shown, and `media.available` is false where frames can't be reached. The connection itself is not handed out.
- *Where it runs.* Browsers with `RTCRtpScriptTransform` use a Worker made from a `blob:` address, so a page with a `worker-src` policy allows `blob:`. Older Chromium uses encoded streams. In Node each Opus packet is a whole frame; video there is refused (`LINK_MEDIA_VIDEO_UNSEALED`). Video in browsers is VP8.
- *What DTLS-SRTP alone protects.* The RTP headers (sizes, times, loudness of audio) and the first 3 bytes of a VP8 frame, 10 of a key frame, which the RTP layer reads. They are authenticated, not hidden, by the record.

**Link over a byte stream** (`log-link-stream.ts`, `/link-stream`). Two services that reach each other directly need neither WebRTC nor the log service: `callStreamLink(stream, peer, …)` on one side and `answerStreamLink(stream, admit, …)` on the other make the same link over any byte stream, such as a TCP connection. Every message is four bytes of length and a frame. The side that was called speaks first:

```
called  ['chronolog/link-stream/4', 'greet',  key id, session, nonce]
caller  ['chronolog/link-stream/4', 'offer',  logId, key, session, nonce, id of the called key, called session, called nonce, encapsulation key, signature]
called  ['chronolog/link-stream/4', 'answer', SHA-256(offer), ciphertext, signature]
```

From here every frame is a record of the link, taken strictly in order. The caller sends the first, and the called side counts the link as open once that one opened. An offer names the nonce it answers, so it works only once. The answer covers the whole offer. The caller takes only the key it called, or looks up the greeting's id among the keys it would link to when it has nothing but an address. The called side asks `admit` about a key's id before it checks a signature or encapsulates, and cuts a stream that has not proven itself within 10 s. How many such streams it lets wait is up to whoever accepts them. A record's first byte says what it is for: the fact protocol (0), the application's notes (1), "are you there" (2) and "yes" (3). After 20 s of silence a side asks, and after 40 s more without an answer it closes the link.

Nothing is trusted to the stream: somebody in between can cut or delay it, but not read, change, reorder or repeat what it carries. They do see the log's id, both keys, and how much is sent when, so for a private log they learn who links to whom.

A session's id is random and fresh at every start. A statement by one session that names another of the same key (`signTwinSession`) could only be signed by a process that was still running after the other began. So a key that gets one naming its own session is in use twice, and a process that was only restarted never gives rise to one, however late its messages come.

**Signal frame** (`log-signal-frame.ts`). Canonical CBOR:

```
[1, 'chronolog/log-signal/v1', logId, author (the id of the key, 32 B), session (16 B), seq,
 issuedAtMs, expiresAtMs, topic, to (id of the recipient's key) | null, body, signature]
body = [0, text] | [1, group, epoch (the commitment to its key, 32 B), nonce, ciphertext]
```

The signature is ML-DSA-65 over the array without its last element. Everybody names themselves by the id of their key (ENTRY_FORMAT.md §4). A receiver takes the key from those it keeps for the log. A frame whose key it lacks is held unverified while it asks for the key, or dropped when it expires. The service relay refuses an id whose key it doesn't have (`SIGNAL_AUTHOR_UNKNOWN`); the sender then sends the same frame once more with the whole key beside it. A frame is at most 60 KiB and lives at most 120 s. A receiver accepts at most 30 s of clock skew. On a private log the body is sealed under the log key group. The frame id `authorDigest:session:seq` is the replay key. A receiver takes each sequence of a session once: it remembers a session, not each frame, with a window of the last 4,096 sequences behind the newest it took (a bit each) and refuses one further behind. Presence frames go by their own last 8 sequences, since a snapshot hands over an anchor as old as its chain. It also pins the session's clock to its newest frame: a frame behind that one which took more than 30 s longer on the way was held back, and is refused (`dropped.late`) even though the allowance for a clock that is off would read it as fresh. A session is remembered until no copy of its frames could be taken again (5 min past the newest issue time as sent). Forwarding and the relay (`{ f: frame }` as the relayed payload) carry the same signed bytes.

A frame whose every recipient the sender links directly is sent as a **link frame**, unsigned:

```
[2, 'chronolog/log-signal-link/v1', session, seq, issuedAtMs, expiresAtMs, topic, to | null, body]
```

The link key authenticates it. Its author is the linked device, its session must be the link's session, and the link transcript binds the log. This covers an addressed frame when each online session of the recipient is linked, and a group frame (or presence) when each online member of the group is linked. A receiver never forwards a link frame, and never re-shares one in a presence snapshot, since it proves nothing to a third member. A frame that some recipient can get only through a forwarder or the relay is signed once, and every copy carries the signature. Over a link this removes the frame's signature and verification: a presence update drops from 5,502 to 200 bytes on the link, and a cursor-sized signal from 5,411 to 109 (`bench/checks/op-costs.check.ts`). A device hands the service a frame with `relaySignalFrame(logId, frame, to, keys)`: the frame's own signature authenticates the request (its author may use the log's signals, an addressed frame goes only to the key it names, and a frame id is relayed once), so each relayed signal costs its sender one signature.

**Rendezvous** (`log-rtc.ts`). Inside an addressed `rtc` frame: `{ v: 4, nonce, peerNonce, seq, body, kem? }`. The frame's author is the sender and its recipient the receiver; an `rtc` frame addressed to nobody is dropped. The offer's `kem` is the link's ML-KEM-768 encapsulation key and the answer's the ciphertext to it (see the link key above). An offer and an answer each carry their ICE candidates (gathered for up to `LOG_RTC_GATHERING_MS`, 2 s; `trickle: true` sends one frame per candidate instead), so a link costs about four frames of 5.6–6 KB through the relay. The rendezvous goes through the relay, so its frames stay signed. Later renegotiations ride the link's sealed reliable lane, unsigned. A dial that fails waits `retry.baseMs` (1 s) doubling to `retry.maxMs` (60 s), stretched by up to a quarter at random, before the next; a peer's hello is answered at once, so attempts follow the dialer's backoff. A hello exchange fixes both sides' fresh nonces. Every later message names both nonces and a sequence, so the SDP, and the DTLS fingerprints it carries, comes from the named member and from this attempt. A first hello from the peer that is newer than everything the current attempt took from it ends that attempt (`LOG_RTC_PEER_RESTARTED`), so two members whose attempts drifted apart meet in the next one. An attempt says hello at once, then less often (1 s doubling to 4 s) until the peer names its nonce, and after that only answers the peer's hellos: with every member dialing several peers, signed hellos repeated every second otherwise flood the relay.

**Fact protocol** (`log-peer-facts.ts`). A link opens only between two devices of the same `CHRONOLOG_PROTOCOL`, so its messages name no version; another number is refused with `PROTOCOL_MISMATCH` when the link is set up. Each message is CBOR `{ t, ... }` of at most 1 MiB, validated field by field on receipt:

| `t` | Fields | Meaning |
| --- | --- | --- |
| `neg` | `d`, `s: 'f' \| 'v'`, `m`, `round`; the first one also `span: { from, need, reach, again? }` | A Negentropy round over the domain's entries (`f`) or the votes on it (`v`). `m: null` ends it. At most 64 rounds. `span` says from when on the two compare |
| `want` | `d`, `s`, `ids` | Copies of entries or votes to send (at most 4096) |
| `entries` | `d`, `entries`, `keys?`, `results?` | Entries as they were signed, and sealed in a private domain (at most 256 or 512 KiB per message) |
| `votes` | `d`, `votes`, `keys?` | Votes on the domain ([order and finality](FINALITY.md)) |
| `presence` | `frames` | Signed presence frames, on link open |
| `body-want` | `ref` | A program body by its `cas:sha256-` ref (at most 4 asked of a peer at once) |
| `body` | `ref`, `at`, `total`, `bytes` | A chunk of that body: at most 512 KiB, in order, at most 16 MiB in all |
| `body-none` | `ref` | The peer has no body to give: it holds none, its registry names none, or its budget is spent |

**Keys beside** (ENTRY_FORMAT.md §4). An `entries` or `votes` message carries in `keys` the whole keys of its signers that the link has not carried in either direction. The linked device's own key is never sent to it. Whoever lacks a key asks with `key-want`.

When a link opens, the lower key starts two reconciliations of every domain both ends read, the authority domain included: one over entries and one over votes (items `(date, copy)`; date 0 where the author is hidden). Negentropy is used rather than a cursor because what a device holds is not a prefix of the log: entries arrive by live push, from several links and from checkpoint starts, so "everything after position n" names nothing. Negentropy finds the symmetric difference in a few rounds whatever the holes.

Two devices that have been on a log for long share all of its past, and neither holds that in memory (see [the fold contract](CRDT_CONTRACT.md#a-device-starts-from-its-own-state)). So each says which times matter to it: after `need` it may lack something, and what is dated up to `reach` it cannot give. `need` is the domain's final time, because a device that sees a domain final up to a time has every entry that counts until then. For votes it is that only while none of them waits for a vote before it. They compare what is dated after the smaller `need`, or after the larger `reach` if that is later. The starting end knows only its own side. If the other finds another time, it begins again with that one (`again`). What a device has to give from before the state it started from, it reads from its store for that one comparison. Nothing is folded for it.

Then each new entry and vote is pushed as it appears, in parallel with the service: this device's own writes and votes when made, and every entry or vote a peer gave this device, to every other link, once (deduplicated per link). A link never sends an item to a peer that is known to hold it.

**Program bodies** ([sovereign domains](SOVEREIGN_DOMAINS.md) §4). Some programs a registry entry names are not embedded in the client and not inline in their entry, such as a rotated finality verifier. A device first looks at its own copy: inline in the entry, or in its CAS. Without one, it asks every linked peer (`body-want`) and, as a fallback source only, the host's content fetch, all at once. The first body that hashes to the ref wins, and the other asks are cancelled. A peer's answer that arrives after that is taken and dropped. The device keeps the won body in its CAS, so later segments read it there and it serves the body on from its own copy.

When every source has answered that it has none, or timed out (one timeout, however many peers), the program is `FINALITY_PROGRAM_UNAVAILABLE`, and its segment decides nothing. Nothing waits for a peer to appear, and no write waits for the body. Only a topic's interpreter is waited for, as its modules are: the fold stops before the first write that needs it, and asks again.

A peer serves a body only under these conditions:
- the log's registry names it, in any entry and at any position;
- it holds the body itself, never by fetching it, so a link is never a relay for other content;
- it is within `PEER_BODY_BUDGET_BYTES` (32 MiB) per link per minute. Past that the asker gets `body-none`.

A peer that stays silent for `PEER_BODY_TIMEOUT_MS` (10 s) counts as `body-none`. The asker checks the assembled bytes against the ref before anything uses them, and the finality runtime checks them again before compiling. These are protocol violations that close the link:
- a body whose bytes do not hash to the ref;
- a chunk out of order;
- a body larger than 16 MiB;
- a body nobody asked for.

## Trust

| From | Trusted with | Checked by the receiver |
| --- | --- | --- |
| A linked peer | Its own link frames (the link key authenticates them as its own, never as another member's) | Each entry and vote by where it belongs (log, domain, group) and the signatures of its author and of those who sign along; a private one, once opened with the group key, by what is inside. Each program body by its ref. Anything invalid closes the link |
| The service relay | Delivery only | Every signal frame's signature, log id, recipient, expiry and skew (read on the relay's clock as a member reads it, `signalClockOffset`), and the sender's right to signal. The rendezvous binds both nonces and the sequence inside signed frames |
| The service as storage | Nothing; at most availability | Everything it returns is checked like a peer's. Its cursors are opaque positions in its own storage. If the log's policy names the service's key, its votes count as one signer's |
| A signal's author | Its own frames | The signature binds the author, session, sequence and time |

**Private domains.** A private domain's entries travel sealed. They are sent only to a peer the log lets read that key group (`holdsGroup`: a reader admitted by the group policy) or that votes on the domain, and only by a device that reads the group or votes there itself: a voter without the key lists the sealed copies ([FINALITY.md](FINALITY.md#votes)). A device without the group neither sends nor accepts the domain.

**Finality.** An entry received from a peer is folded provisionally, as a write is before it is final. Finality comes from the votes of the domain's settlement signers ([order and finality](FINALITY.md)), and votes travel over links like entries. A member that holds the entries and votes finalizes the same cut as every other member, whether it got them from peers or from the service; nobody can advance it without the signers.

## What the service still does

- The rendezvous: `rtc` frames go through the relay until two members are linked.
- Relaying signals and presence to members no link reaches, and announcements (see presence).
- Telling the members that the log changed (`$log`, a change notice per stored commit).
- Storage: entries, votes, lockboxes and keys, checkpoints and content, for members that are offline at the same time.
- Voting, only when the log's settlement policy names its key.
- Anything a member could not get from its links. Its periodic or pushed sync still pulls from the service.

None of this has to be there for devices that are linked already. While the service gives no answer they write, change rights, let devices in and remove them, start new keys and make all of it final ([a service that is silent](FINALITY.md#a-service-that-is-silent)). A removed device is told by those it is linked to: each sends it the entry by which it no longer reads the log, takes nothing from it any more, and closes the connection a second later.

## Pausing the network

`app.network.pause()` takes the session off the network until `app.network.resume()`. While paused it holds no peer links (the open ones close before `pause` resolves, and dials in flight are abandoned), dials no one and answers no hello (`peers.connect` fails with `LOG_NETWORK_PAUSED`), keeps no signal stream, and syncs nothing with the service. Its writes stay queued (`status.pendingOperations`) and its state stays readable. Its signals and presence reach its sibling tabs on the machine alone. `setOnline(true)` while paused takes effect on `resume`. `resume` dials the neighbourhood again with no backoff left from before the pause, opens the signal stream, announces the session's presence through the relay (the others may have let it lapse) and syncs, which sends the queued writes. A frame sent to the session during the pause that is still unexpired may arrive after `resume`, as after any reconnect.

The status says which it is: `status.network` is `paused`, `offline` (after `setOnline(false)`: no sync, though links and signals stay up) or `online`; `status.links` counts the open peer links and `status.signalStream` whether the signal stream is open; `status.online` is false while paused. A page on an owner port calls the same `network.pause()` and `network.resume()`, and its `network.paused` follows the status.

## The service connection

Each session holds one signal stream to the service (`watchSignals`; a hibernating WebSocket in Tendriller), its only signal channel. It hears on it the relayed signal frames addressed to it or its groups (offers, answers, signals for members no link reaches, announcements) and the log's change notices, and sends its own frames on it (`{ relay, args }`, one at a time, in order). Entries, votes, presence and further rendezvous go over links. Neither signals nor frames go by request: the service takes no `relaySignalFrame` or `readSignals` call. When the stream drops or will not open, the session opens another after 250 ms, doubling with each failure in a row up to 4 s, a quarter more at random (`SIGNAL_STREAM_RETRY_MS`, `SIGNAL_STREAM_RETRY_MAX_MS`); a frame sent meanwhile waits up to 5 s for the stream, then fails, and the links carry signals among members. A listener the relay refuses waits 10 s, doubling to a minute, or until the authority changes.

Who may send signals is decided alike by the relay and by every device that receives a frame. A reader may. On a page whose signal domain is public, a guest may where guests may write: anyone where anyone may, or, where signed-in guests may, a guest one of whose accepted guest facts carried a valid sign-in, until that sign-in expires (`signedInGuestMaySignal`). The relay keeps the latest such sign-in per signer with the log; a device learns it from the guest facts it folds. Holding a sign-in that no accepted fact carried yet is not enough. A ban comes before every guest rule (`guestMaySignal`): a guest whose key, or the account of the sign-in it holds, is banned may not send, on an anyone-writes page too, and the relay refuses its polls as well. A device judges this by the latest authority it folded: it drops such a signer's frames and presence (`presence.get`, `members`, and the presence it forwards to a new neighbour) from the moment it folds the ban.

A device that may not send signals (a visitor on a page it only reads: no reader, and no guest writes it holds standing for) hears signals and sends none. `app.signals.canSend` is false, `send` fails with `SIGNAL_UNAUTHORIZED` at once, its presence publishes nothing and its mesh dials and answers no one, so the relay never refuses its frames. A connection opened with `connectLogService(url, { signals: false })` carries no signals at all: its sessions sync entries only (no stream, no relay; for short-lived connections).

A signer keeps one timer for the next vote it owes (`LogSession.nextVoteDueAt`): the vote that closes a window comes when the window passes, though nothing is written after it.

A change notice syncs a session with no link at once. A notice names the entries the service stored since its last one by opaque tags (`noticeTag`, 16 bytes of SHA-256 over a per-log, per-domain key and the entry's id), at most 32 a part (`NOTICE_MAX_ENTRIES`; past that, or after a restore, it names none): public domains' in `entries`, other domains' by domain in `sealed`. A listener that may not read the log (a guest of a public signal domain) gets it without `sealed` and `lockboxes` (`noticeForGuest`; a host passes each notice through `LogService.signalFor`), so it learns no private domain, entry id or private write count. A linked member waits 400 ms (`CHANGE_LINK_GRACE_MS`) for its links, then defers to at most every 10 min (`CHANGE_SYNC_LINKED_MS`) if it holds every tag named (`LogSession.holdsTag`: the tag of each entry it took, noted once as it took it), those of a private domain it cannot read aside. Otherwise a link did not bring something, or the writer is outside the mesh, and it syncs at once; so does a member that lacks a group key when the notice names its lockbox (`lockboxes`, by `lockboxTag`: the group, the epoch and the member it is for). Votes are not named, only flagged (`votes`, which says no more than the notice's coming does). Links pass on only the votes a member pulled, so if every linked member waited, the service's votes would reach none of them and nothing would become final. A linked member that took no new vote in the grace syncs at once. A signer of the log's votes syncs on every notice, since its sync signs and hands in what it owes.

**A sync asks only where there may be something new** (`LogSession.mayLack`). A notice names the domains it is about (`domains`; a guest hears no names), and a sync pulls those of which the device lacks an entry or votes, and no others. A write of its own and a chore that falls due, such as a checkpoint, a vote or a right that ends, pull nothing. Where the device can't tell, it asks the service one question for all domains, `newsSince`, with its cursors, and pulls those the answer names. A domain into which it has just handed something itself it pulls without asking, since there is something new there for certain. It has to ask when it opens or comes back, when its stream opens, when somebody calls `sync()`, on every sync without a stream, and once in ten minutes at most with one (`CHANGE_SYNC_LINKED_MS`), since a connection can be dead without showing it. A write of its own shows that sooner: the service tells everybody of it, its author too, and where that doesn't come within 10 s (`OWN_NOTICE_MS`) the session opens another stream. What it hears while an answer is on its way counts, since the answer may be older ([AskOnlyForNews.tla](../specs/tla/AskOnlyForNews.tla)). `LogSession.syncWithHost()`, called directly, pulls every domain.

**Keys a device owes.** A member that may admit or deliver keys owes every member entitled to a group each of its epochs' keys it holds. In a circle every member owes the current one, and a person's devices owe their keys to what works for that person. Which ones follows from the log and from what is delivered, never from who let a member in or how the device heard of it: every change of the log's authority (from a link, the service, or an entry of its own) and every key it gains makes it look again. It hands linked members theirs at once, with no request. Looking asks nobody anything: with nothing owed there is no request, however many members are online. If 0.4 s later it still has something to do about keys, it syncs: that stores what the service lacks, for members no link reaches, starts the epoch a group waits for, publishes this device's own wrap key and fetches a key it lacks. Several members online may owe the same. The one whose entry made the change does it at once, else the first by device id among those presence shows who hand keys to everybody (in a circle, among its members); each next one follows 1.5 s later (`KEY_TURN_MS`), only if it is still missing. The others learn that it is done from the service's notice, which names the stored lockboxes, and ask nothing. An explicit `sync()` delivers everything owed, whoever's turn it is. `status.owedKeys` names what it could not deliver yet. A delivery the service does not answer holds up the next one, and the rest of a sync, for 20 s at most (`KEY_WORK_PATIENCE_MS`).

**Load and cost.** `log-server-load.test.ts` runs pages of `CHRONOLOG_LOAD_SIZES` members (default 1 and 6) for 10 simulated minutes, with a write a minute and a signal per member a minute. It counts requests and held sockets. Measured in December 2026, with a Cloudflare cost model (Workers $0.30/M requests, Durable Objects $0.15/M requests and $12.50/M GB-s at 128 MB; outgoing WebSocket messages and pings free; a hibernated object bills no duration; one reconnect per member-hour assumed):

| Page | Requests/member/min (background) | Sockets/member | Mesh formed / returning member's first link | $/page-month |
| --- | --- | --- | --- | --- |
| Idle, one member | 0 (0) | 1, hibernated | – | 0.0003 |
| 6 members | 1.37 (0.33) | 1 | 2.0 s / 1.3 s | about 0.12, by its requests |
| Mailbox polling, round 2 (6 members) | 1.37 (0.87) | 0 | 5 s / 13 s | 0.25 |
| First socket design (6 members) | 4.47 (2.73) | 1 | 2 s / 1.3 s | 0.37 |

At 6 members the rest is the writer's own pulls and the signer's syncs (`pullAfter(write)`), its closing votes included. A member's background is its share of pulls for writers outside the mesh and the 10-minute linked sync.

## What a page calls

A page on the Tendriller kit or desktop opens its session with `peers`:

```ts
const app = await LogApplicationSession.open({
  ...sessionOptions,
  // The host's ICE answer (Tendriller: GET _tendril/peers/ice), fetched again once its credentials expire
  peers: { ice: cachedIce(() => fetch('/_tendril/peers/ice').then(r => r.json())) },
})
app.peers.onChange(peers => render(peers))
const leave = app.signals.join('cursor')
for await (const s of app.signals.subscribe({ topics: ['cursor'], signal })) draw(s.authorId, s.payload)
await app.presence.set({ name, colour })
```

Here `cachedIce` stands for the page's own cache: it returns `{ iceServers, iceTransportPolicy }` from the last answer until its credentials expire. In a Worker, the Worker opens the session with `peers: { endpoint: port1, ice }` and the page calls `serveWorkerWebRtcConnections(port2)`; the page lists the links (`onPeer`, `getPeer(peerId, peerSession?)`) with their streams and media, one per linked session of a device (`PagePeerHandle.peerSession`). A page connected to a session served over a port (`connectLogApplication`) gets the owner's `signals.join`, `presence` (with `members()`) and `peers`, kept current by events.

The ICE configuration is the page's input. Chronolog does not choose STUN or TURN servers: the page passes the `RTCConfiguration` its host provides, through `peers.ice` (and `app.peers.setIce`). A page that opens a direct connection itself (`connectLogPeer`, `connectWorkerLogPeer`) passes the same configuration as their `configuration` option.

## Tests

| File | What it covers |
| --- | --- |
| [log-peer-mesh.test.ts](../packages/peer-session/src/log-peer-mesh.test.ts) | Five members get facts over links while the service pull is paused, then agree with the service and after reopening; a Worker member; a private domain never reaches a non-reader; redial after a dropped link with a stable operation id; a removed member's link closes at once; dials to a peer that can never be reached grow with the log of the time, and relayed bytes with them; two sessions sharing one device key are each linked and each receive a third member's signals, and one no link reaches gets them over the relay though the other is linked |
| [log-peer-facts.test.ts](../packages/peer-session/src/log-peer-facts.test.ts) | A forged fact and a forged vote from a peer are rejected; a peer serves a program body its registry names within its budget, and nothing past it; a wrong or oversized body is a violation; a peer without the body is unavailable at once |
| [log-network-pause.test.ts](../packages/peer-session/src/log-network-pause.test.ts) | A device's tabs hear each other's signals (`via: 'tab'`) and presence over the sibling channel, and a tab never forwards a sibling's frame to its links; a tab opened later hears a sibling's presence at once; a frame altered on the channel is dropped as forged. A paused session closes its links, dials no one, keeps its writes queued and its signals off the network and reports `paused`, stays paused when set online, and links, syncs and signals again on resume; a page with write access on an owner port pauses and resumes the owner's session, and a read-only page may not |
| [log-signals.test.ts](../packages/peer-session/src/log-signals.test.ts) | Relay-forged and altered frames are rejected; group frames reach only group members, over links and over the relay; presence join, expiry and leave; a member alone sends the relay nothing after announcing and answers a newcomer; a linked member syncs on a notice of a fact no link brought, and skips the sync for a private write its links carried; a guest's notice holds public tags only, and a member holds the tags of what it took, again after reopening; a signer closes a window though nothing is written after it; in a full mesh nobody forwards a frame, and a chain forwards to the member its author does not link |
| [log-server-load.test.ts](../packages/peer-session/src/log-server-load.test.ts) | Requests, sockets, mesh formation, and a returning member's first link (at most 2 s) for an idle page and a page of six |
| [log-peer-mesh-scale.test.ts](../packages/verify/src/log-peer-mesh-scale.test.ts) | Twelve members, at most eight links each, and a fact crossing the ring in several hops |
| [log-rtc-signaling.property.test.ts](../packages/verify/src/log-rtc-signaling.property.test.ts) | The rendezvous over a relay that drops, duplicates, delays, rewrites, impersonates and replays signed frames |

`createMemoryRtcNetwork` (`@chronolog/peer-session/testing`) runs the real negotiation, rendezvous, lanes and fact protocol in process. It can block pairs and cut links.
