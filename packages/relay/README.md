# `@chronolog/relay`

Hides a client's network address from a log service or an executor. A **relay** sees who asks and can't read what. The service's **gateway** reads what is asked and sees only the relay. It is for private computing ([why](../../docs/PRIVATE_COMPUTE.md#13-anonymity-of-the-commissioner)) and works for any HTTP service.

**No outside review so far.** The envelope is a standard one; the keys, the path and the code around it are ours.

```ts
import { verifyMLDSA65Sync as verify } from '@chronolog/crypto'
import { createRelayClient, defaultPath } from '@chronolog/relay'

const client = createRelayClient({ service, relays, path: defaultPath(relays), verify })
const log = connectLogService('https://page.example/_tendril/log', { fetch: client.fetch, signals: false })
const result = await client.pickUp('https://page.example/result')   // at random times, until it is there
client.review                                                       // who on the path sees what, for a screen
```

`signals: false` is needed: a WebSocket doesn't go through the relay and would show the address. **The same holds for everything else a page loads from the service.** Use one client for each name that a person acts under.

## The path is the person's choice

`PathSetting` is plain JSON, for an app or the OS to keep with the device's own settings and to show. A page must not be able to change it. `parsePathSetting` reads it, and refuses whatever it doesn't understand.

```json
{ "v": 1, "relays": ["tendriller", "other"], "network": { "kind": "tor" }, "distinctOperators": true }
```

| Setting | What it does |
|---|---|
| `relays` | Ids from the app's list (`RelayListing`: id, operator, address, keys), nearest first. Any relay will do; the first of the list is the default. Two or more are a chain, each request sealed inside the one before, so each party learns only its neighbours |
| `network` | How the first address is reached: `direct`; `socks5` with a `proxy`; `tor` (its proxy is `socks5://127.0.0.1:9050` unless set); `tor-browser` |
| `distinctOperators` | Refuses a path on which one operator or signing key stands twice, the service's included. Off by default; `review.warnings` says `same-operator` either way |

- **If the path fails, the request fails** (`RelayError`). Nothing here goes round a relay, drops one, or connects directly. An empty path without a proxy is refused too (`RELAY_PATH_EXPOSED`). Somebody who wants no relay uses `fetch`.
- **Tor in Node and the CLI:** pass `socks: socks5Transport` from `@chronolog/relay/socks`. Names are looked up by the proxy. Each client gets a circuit of its own.
- **Tor in a browser** works only if the browser itself runs over Tor. A page can't check that, so `tor-browser` needs an `onion` address in the first listing, which nobody finds without Tor. *Not tried in Tor Browser.*
- With `tor` and no relay, the service's own gateway is asked, at its `onion` address if it has one.
- **Who runs a relay is what the list says.** Nothing proves it.

## How it works

The envelope is [Oblivious HTTP, RFC 9458](https://www.rfc-editor.org/rfc/rfc9458) byte for byte, around [binary HTTP, RFC 9292](https://www.rfc-editor.org/rfc/rfc9292), with one suite: **ML-KEM-768, HKDF-SHA256, AES-256-GCM.** As of 2027-01-01:

- HPKE's [registry](https://www.iana.org/assignments/hpke/hpke.xhtml) has ML-KEM-768 as `0x0041`. [draft-ietf-hpke-pq-05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt) (July 2026) defines it and is not an RFC yet.
- I found no draft about Oblivious HTTP with post-quantum keys. None is needed: RFC 9458 takes any KEM of that registry.
- It is ML-KEM alone, as everywhere in Chronolog. The draft also has hybrids with X25519 or P-256.
- [Chunked messages](https://www.ietf.org/archive/id/draft-ietf-ohai-chunked-ohttp-08.html) are not built: an answer arrives whole.

| | Relay (`createRelay`) | Gateway (`createGateway`) |
|---|---|---|
| Sends on | the body alone, to gateways on its list | a request made from the sealed message alone, to addresses that `serves` allows |
| Refuses | what is not sealed or not padded | any header not on the list. **No `cookie`, no `authorization`:** each says who asks |
| Stores | one key statement a day for each gateway | its keys, and hashes of the requests it has opened |
| Logs | nothing | nothing |

**Keys.** A gateway has one key for each UTC day, signed with its ML-DSA-65 key, which the client knows from its list. *Against a key made for one person, to recognise them by:*
- The day follows from the clock, and the statement has no field that could vary. **Two keys for one day are two signatures that contradict each other**, and anybody can check that (`RELAY_KEYS_DIFFER`, `evidence`).
- The statement is fetched over the path, and a relay gives everybody the same copy all day.
- `witnesses` are further places that must name the same key: a public log, another relay (`relayWitness`), another member. **Without a witness, a relay and a gateway that work together can still mark somebody.** Best is a log on which the gateway's operator puts tomorrow's statement today (`keys.statement(epochAt(Date.now()) + 1)`).

A key is deleted five minutes after its day. Whoever steals the keys later can't open older requests, as far as the store really deletes them. Until then they can: there is no forward secrecy within the day.

**Sizes** are powers of two from 4 KiB to 4 MiB, both ways. Each further relay adds up to a doubling.

**Repetition.** A request carries its time, to the minute. The gateway takes it within five minutes of its own clock, and remembers all it has opened for as long as they could be taken, *also those it refused:* one dated ahead could otherwise be brought again later. A client whose clock is wrong tries once more with the gateway's clock, on the gateway's sealed word. On a relay's word it never tries again. `error.sent` says `no` or `maybe`. After `maybe`, send again only what may be done twice; an entry of a log has one id however often it arrives.

**Limits.** **The relay is open to everybody.** Admitting only known people would need a sign-in there, and then the relay would have names beside the addresses. Instead:
- It leads only to the gateways on its list, so it is no open proxy.
- It counts requests by address (an IPv6 /64), under a tag that changes every hour. The secret of the tag can undo it by trying all IPv4 addresses, so it stays in memory or in a Worker secret.
- The gateway can count only everybody together. What one *person* may do is for the service to decide by what stands in the request: a signed entry, a purse's pass for the day, or a proof of membership without a name.

**Results that take long.** Limits are 25 s at the gateway, 30 s at the relay, 60 s at the client. A service may hold a request for up to about 20 s. For anything longer use `pickUp`. It waits a random time before each try, the first included, and every try is a new request. Holding a request open would tell the relay when the result came.

## What it does not hide

- **Time.** Whoever sees both ends matches them by when things happen. Nothing is delayed or mixed here. With few users, one look is enough.
- **One operator at both ends.** If tendriller runs the relay and the log service, **it can join address and content by time, and the relay protects only against others**: executors, members, readers, and whoever gets hold of the service's records alone. It is then a promise, not a property.
- **Cloudflare** ends TLS for the relay and for the service, if both are there. It sees the address, the time and the size at one end, and the content at the other. What it keeps itself is not in our hands.
- **That somebody uses the relay at all,** and how much, from their network and the relay.
- **What the request says.** A signature by an account's key, a name, a program nobody else uses.
- **What a person looks like to the service over time,** if they use one key for several requests.

**What another relay adds**
- *Somebody else's relay in place of the service's own* adds the most: then no single party has both ends. The two can still compare notes.
- *A second relay by a third party* helps if the first one and the service do work together. They then have no bytes in common, and the first doesn't know which service was asked. They still have time and size. So with tendriller's relay and service, a relay in between that somebody else runs makes the match harder, and doesn't prevent it.
- *Tor* hides the address from the first relay too, and is made for more than we are. It too can be seen through by whoever watches both ends.

## What is checked

- **Tests:** the envelope against the HPKE of `@chronolog/crypto`, whole requests with a record of every byte each party gets, chains, Tor by a stand-in proxy, and failures at every place.
- **Model:** [`specs/tla/RelayPath.tla`](../../specs/tla/RelayPath.tla), with corrupt relays that keep, repeat, drop and lie: no shorter path, nobody knows both ends, an ask is done once at most. Eight variants each leave a rule out and must fail. Writing it showed the gap with requests dated ahead.
- **Not proved yet:** `src/rules.ts` holds the decisions as pure functions (size classes, the time window, how long to remember, who sees what, when a path shows the address), with their laws written for LemmaScript. Chronolog doesn't have that step. The ledger does (`scripts/check-all.ts`, "dafny"). It takes the pinned `lemmascript` development dependency, Dafny 4.11 or later on the machine, `lsc regen` for the file, and the step in the checks. The byte formats of `bhttp.ts` are beyond it for now.

## Mounting it

Two parts that share nothing: the relay in a Worker or process of its own, without logs, and the gateway beside the service. **Tendriller's are an example to read** (not deployed yet): `server/src/relay/worker.ts`, `server/src/relay/gateway.ts`, `server/wrangler.relay.production.jsonc` and `docs/RELAY.md` there. Until this package is released it has the source as a copy, so the core rests on `@chronolog/crypto` alone and takes ML-DSA-65 as functions.

```ts
const relay = createRelay({ gateways: [{ url }], address: request => request.headers.get('CF-Connecting-IP'), limiter, tagSecret })

const keys = new GatewayKeys({ gateway: url, signer: { publicKey, sign: message => signMLDSA65Sync(seed, message, publicKey) }, store })
const gateway = createGateway({ keys, replay, serves: to => isLogCall(to), target: request => service(request) })
```

- **A gateway remembers every request it opened for as long as its key could open it**, two days and a little: sooner, a replayed request could be answered "I did nothing" and be sent a second time by a client that believed it. The store for `replay` has to hold that many; the one in memory holds 100,000 and then refuses.
- **A gateway that runs in several places** needs one `store` and one `replay` for all, both of which decide in one step. Call `keys.tend()` from a timer.
- **On Cloudflare, reach the gateway over a service binding.** A fetch within one zone hands on the client's address (`CF-Connecting-IP`).
- **Databases that can go back in time** bring deleted keys back for as long as that reaches.
- **Requests from the gateway have no address.** Whatever counts by one must not take them all for one visitor.
- Switch off every log of the relay, the platform's too.
- To stand second in a chain, a relay needs a gateway of its own: `target` is then its `createRelay` handler, and `serves` its own address.

In Node: give `createRelay` the socket's address (`address: request => addresses.get(request) ?? null`), and never `X-Forwarded-For` unless your own proxy sets it.
