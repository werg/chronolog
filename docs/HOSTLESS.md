# Hostless logs

`tools/chronolog-peer.mjs` runs a public or private log between devices with no hosted service. Each device keeps its own SQLite file and syncs directly over Iroh. A device that runs `serve` on an always-on machine serves the log to the others, so it acts as the mirror. Replication is the same Iroh sync as [Replication over Iroh](IROH.md).

Run it from a checkout with Node 22.15+ and `pnpm install`. `pnpm peer <command> ...` runs the tool. The examples below call it `chronolog-peer`.

## Two devices

Each device creates a directory and a member file:

```sh
chronolog-peer init ./alice
chronolog-peer init ./bob
```

Alice creates the log, naming Bob in genesis, and writes a join bundle. Add `--private` to make the log private:

```sh
chronolog-peer create ./alice --member ./bob/member.json
chronolog-peer write ./alice "hello"
```

Bob joins with the bundle, which carries the genesis and its CAS nodes but no facts. Facts arrive on the first sync. Alice serves and Bob dials her ticket:

```sh
chronolog-peer join ./bob ./alice/join.json
chronolog-peer serve ./alice --ticket-file ./alice.ticket
chronolog-peer sync ./bob "$(cat ./alice.ticket)"
chronolog-peer read ./bob
```

Either peer can serve and either can dial. A note that starts with dashes goes after `--`: `chronolog-peer write ./alice -- "--draft--"`.

## Adding and removing members

An administrator admits a member from their member file. The new member joins with the same bundle and then syncs:

```sh
chronolog-peer init ./dave
chronolog-peer admit ./alice ./dave/member.json        # reader and writer
chronolog-peer join ./dave ./alice/join.json
chronolog-peer sync ./dave "$(cat ./alice.ticket)"
```

`--reader-only` admits a reader who cannot write, and `--administrator` also lets the member admit and remove others. `admit` uses `session.admitMember`. On a private log, the same operation seals the current key epoch to the new reader, so no key file is exchanged.

`chronolog-peer remove ./alice ./dave/member.json` removes a member with `session.removeMember`. On a private log the removal rotates the log key in the same operation, and the command prints the new epoch, so the removed device holds no key for anything written afterwards. Serving peers refuse it from then on.

## Private logs

`create --private` makes a private log. Genesis carries no key lockboxes, so `create` rotates the key once, which seals the first epoch's key to every genesis member. Epoch keys are kept in the device's key store inside `device.sqlite`, never in a side file. Later members get keys through admission. A device learns its key on its first sync after genesis or admission; until then `write` refuses and `read` says why.

`chronolog-peer rotate ./alice` rotates the key again, for example after a device may have been exposed. Each rotation links back to the previous epoch, so members still read older notes.

## Who can connect

A serving peer checks every link. A device that is not a member is refused (the serving peer logs `PEER_MEMBER_REQUIRED`), and its `sync` fails with a message saying the device is not a member. A non-member cannot write: its own device rejects the note with `writer_required`.

- **Private log:** a non-member receives nothing it can read. Its `read` stays empty.
- **Public log:** the notes are public. A non-member that has the join bundle and a ticket receives them before the serving peer closes the link. Use `--private` when the notes are not for everyone who learns a ticket.

## Live follow and the control socket

`serve` and `follow` hold the device open, keep every connection open after the first sync, and print each note as it arrives from any peer. They print notes as JSON strings, so a note cannot send escape sequences to the terminal.

```sh
chronolog-peer follow ./bob "$(cat ./alice.ticket)"
```

`follow` redials when the link drops or the peer is unreachable, backing off up to 30 seconds. The endpoint's key is kept in `endpoint.key` in the directory, so a restarted peer keeps its endpoint ID. With Iroh discovery (the default), or with `--local` and the same `--port`, an old ticket reaches it again.

While `serve` or `follow` runs, `write`, `read`, `admit`, `remove`, `rotate` and `sync` in the same directory go through a Unix control socket (`control.sock` in the directory) to the running process. Without a running peer they open the device directly. A routed `sync` dials with the running peer's endpoint, so `--local`, `--relay` and `--port` are ignored and the command says so. Only one `serve` or `follow` runs per directory; a second one exits with an error.

Keep the directory path short, because Unix socket paths are limited to about 100 characters. If a peer was killed without cleaning up, a stale `control.sock` is ignored and the device opens directly.

## DHT rendezvous

A ticket has to be shared out of band unless the peer publishes it to the BitTorrent mainline DHT under the log ID:

```sh
chronolog-peer serve ./alice --dht
chronolog-peer sync ./bob            # no ticket: look the log up in the DHT
chronolog-peer follow ./bob
```

A log has 8 signing keys derived from its log ID. A serving peer publishes its ticket as a BEP44 mutable item into the slot picked by its endpoint ID. It republishes every hour, and every minute while no DHT node has stored the record. A joiner reads all 8 slots and tries each ticket it finds. Two serving peers can land in the same slot; the later record wins, and the joiner still finds a peer that holds the log. The records use `bittorrent-dht` and Node's built-in ed25519.

- **Anyone who knows the log ID can read the records and can overwrite them.** The signing keys come from the log ID. The records only point to an endpoint, and the sync still verifies every fact and enforces membership, so a forged record can waste a dial. It cannot add data. A log ID is therefore a rendezvous secret for discovery, though it does not make a public log private.
- **The public DHT sees the log ID's derived keys and the endpoint addresses in the ticket.** Use `--dht-bootstrap host:port` to run against a private DHT.
- A record expires from the DHT after about two hours, so a peer that stops running disappears from discovery.

## Commands

| Command | Purpose |
| --- | --- |
| `init <dir>` | Create a device and write `member.json`. |
| `create <dir> --member <file>... [--private]` | Create a log. Writes `log.json` and `join.json`. |
| `join <dir> <join.json>` | Join a log from its bundle. |
| `admit <dir> <member.json> [--reader-only] [--administrator]` | Admit a member after genesis. |
| `remove <dir> <member.json>` | Remove a member. Rotates the key on a private log. |
| `rotate <dir>` | Rotate a private log's key. |
| `write <dir> <text>` / `read <dir>` | Append a note or read all notes. |
| `serve <dir> [--ticket-file f] [--dht]` | Accept connections, keep them open, print new notes. |
| `follow <dir> [<ticket>] [--dht]` | Dial a peer, keep the link open, redial when it drops. Without a ticket it looks the log up in the DHT. |
| `sync <dir> [<ticket>]` | Dial a peer, synchronize once, close. Runs through a running peer for the directory if there is one. Without a ticket it looks the log up in the DHT. |

Options for the networking commands: `--local` binds loopback only, `--relay <url>` uses a self-hosted Iroh relay, `--port <n>` binds a fixed UDP port, `--dht` publishes to the DHT, and `--dht-bootstrap host:port` uses a private DHT node (repeatable). Without `--local`, the endpoint uses Iroh's N0 preset: public discovery and public relays. It waits up to 30 seconds to reach them, then exits with an error.

## Files in a device directory

`init` creates the directory with mode `0700`, and every command that opens the device sets it again, because the directory holds the device's keys.

| File | Contents |
| --- | --- |
| `device.sqlite` | The device: its signing and wrap keys, its epoch keys, and its copy of the log. Back it up; it is the device. |
| `member.json` | The device's public signing and wrap keys, to hand to an administrator. Not secret. |
| `log.json` | The log ID and whether the log is private. |
| `join.json` | The join bundle: the genesis and its CAS nodes. It holds no keys. |
| `endpoint.key` | The Iroh endpoint's secret key (mode `0600`). Delete it to get a new endpoint ID. |
| `control.sock` | The running peer's control socket (mode `0600`). |
| `peer.lock` | The lock that lets only one `serve` or `follow` run per directory. |

## Native code

The tool lives under `tools/` and is not part of any package, so nothing it loads reaches a package's import path. It uses Iroh through `@chronolog/peer-session/iroh`, the Tier 2 adapter: `@number0/iroh` is an optional peer dependency with prebuilt binaries for Linux (x64, arm64 and arm, glibc and musl), macOS on arm64, Windows (x64 and arm64) and Android. The tool loads it only for `serve`, `follow` and `sync`. On a platform without a binary those commands exit with an error that says so, and the other commands still work. DHT discovery adds no native code: `bittorrent-dht` and its dependencies are plain JavaScript, a root development dependency of the checkout, and the record signatures use Node's built-in ed25519.

## Limits

- **Availability is the mirror's.** Data is available only while some peer that holds it is running.
- **One application.** The tool carries a built-in notes application: each note is a string of up to 4096 characters. Other reducers need a code change.
- **Tickets and log IDs are shared out of band**, unless the DHT carries them. Anyone with a ticket can dial that endpoint; the serving peer then decides as described in [Who can connect](#who-can-connect).
- **Metadata.** Iroh relays, Iroh discovery and the DHT can see endpoint IDs and IP addresses, as described in [Replication over Iroh](IROH.md). An endpoint ID stays the same across restarts until `endpoint.key` is deleted.

## Tests

`pnpm test:peer` runs the end-to-end suite in `tools/chronolog-peer.test.mjs`. It starts real peer processes over loopback and a private local DHT node, and takes about 3 minutes. It covers command-line errors, directory and socket permissions, the two-device flow, refusal of a non-member on a public and a private log, admission after genesis, removal with key rotation, live follow with a redial after the serving peer restarts, `sync` through a running peer and past a stale socket, and DHT rendezvous from the log alone. It does not exercise Iroh's public relays or the public mainline DHT.
