# The independent reference of `chronolog-he`

Python, integers only, standard library only. Written from `docs/HOMOMORPHIC.md` alone (its §16.1) by somebody who has not read the Rust. It is slow and not constant-time. Never use it with real keys.

```sh
cd rust/he/ref
python3 vectors.py            # writes vectors.json, about a minute [est.]
python3 test_ref.py --all     # every self-test, and vectors.json made again and compared; about a minute [est.]
python3 test_ref.py           # the quick half, about 6 s
python3 vectors.py --full --only b13_n4 --out /tmp/b13.json    # every byte, to find the first one that differs
```

| File | What |
|---|---|
| `b3.py` | BLAKE3, hash and keyed, as extendable output. Checked with the official `blake3_test_vectors.json` (BLAKE3-team/BLAKE3, `test_vectors/`) |
| `mlkem.py` | ML-KEM-768 by FIPS 203 with given seed and coins. No Python library was at hand, so §16.1's "from a separate library" is met by comparing with fixed answers of `@noble/post-quantum` 0.7.1 |
| `cbor.py` | Chronolog's canonical CBOR |
| `he.py` | the scheme, in the order of the document |
| `vectors.py`, `test_ref.py` | the vectors, the self-tests |

While the vectors are made, every ciphertext in them is decrypted with the whole secret, its plaintext is compared with the one reckoned over the integers, and its noise is measured and held against its bound.

## What the document leaves open (F)

Of §10.4, and how it is read here:

- **The records of a key and a ciphertext.** §10.1 and §11.1 no longer give them `set`, `s` and `level`, nor the set's name to `"own"`, while §10.4 has B check all three. Here they are as they were, with these fields and with the name.
- `count` 0 is taken from a tally like any other, also with no row, and never for a period that is over.
- `asked` is not empty and strictly ascending. All answers of one call come from one product and the same `coins`, and each is what it would be were it asked for alone.
- The noise that A is shown is `|x − [x]_t| / t`, without a sign. A score above `d·most·queryMost` is not refused, as the text does not ask for it.
- A `MatchAnswer` with a `t` that is none of the three is refused on reading, before it is compared with what was asked.

Checked and found right: every prime, every `ψ`, `L_s`, `L_e`, `ν_fresh`, all entries of both tables of §8.7 and the numbers of §4.5 and §13.4 that rest on them, the relinearisation identity with `ε_rlk`, every rule for `ν` at its edges, that the one rounding stays within `ρ`, and the table of message bounds over random circuits on true integers.

Taken as meant: integers in samplers are little-endian; samplers that share a stream go on at the next byte that was not read; in `Capped` the counter comes after `x`; `inputsDigest` takes the `ctid` that the row has, also of an input whose proof or content failed.

## The layout of `vectors.json`

`{format: "chronolog-he-vectors/8", toy: false, <section>: …}`, keys sorted, always the same bytes. A reader must refuse `toy: true`.

- **Bytes** are a hex string, or `{len, sha256, head}` above 4,096 bytes (`head`: the first 32 bytes in hex). With `--full` all are hex strings.
- **Integers** that can pass 2^53 (`nu…`, `noise`, smudging, deltas, `t` in `bounds` and `single`) are decimal strings. All others are numbers, also the fields of a predicate, which go up to 2^64 − 1: whoever reads JSON numbers as floats takes the predicate from its `bytes`.
- **Small signed vectors** (`s`, `e`, `u`, `e0`, `e1`, ternary, cbd21) are bytes, one `i8` for each coefficient.
- **Polynomials** are `pack_w`, prime-major.
- **Sparse plaintexts** (`m`, `query`) are `[[index, value], …]`; the rest is zero.
- **A ciphertext** is `{level, nu, ctid, bytes}`, `bytes` being the whole record. Those that were opened also have `noise` (what is really there; not for comparison with the crate, unless it measures) and `values` as `[[index, value]]`.

| Section | Holds |
|---|---|
| `params` | for each set `n, q, p, psi` (with that of `P` last), `l_s, l_e` |
| `hash` | `tags`: `T` of each tag of §11.3; `cases`: `h`, `prf` under `key`, 200 bytes of `xof` and `prf_xof` |
| `samplers` | `uniform_ntt` from `XOF(tag, x)`, `ternary` and `cbd21` from `PRFX(key, tag, x)` (`consumed`: bytes read), `smudge` (four in a row from one stream), `subset_secret` |
| `ntt` | for each prime: `a`, `ntt_a`, `b`, `a_times_b` in the coefficient domain, and the NTT of `X` |
| `pack` | values, bytes, and bytes to refuse since the first value is `q` |
| `committee` | for each `n`: subsets by rank, `dealers`, `redealers` (the next after the first is voided), `dealers_without_seat_0` (it posted no Deal), `ranks_of` each seat |
| `content` | the `name` (root in Chronolog's store, no plain SHA-256) of `len` bytes, each 0 or its index mod 251, at the edges of 65,536 bytes and 64 pieces. Every `cas` and `content` of the other sections is made so |
| `turns` | deals and passes over 7 seats, one after the other: `turns` at the start, then `steps` of `kind` `deal` or `pass`, by `seat`, a pass against `dealer`, with the `ranks` it names, those that it `counts` for (empty: the program refuses the entry) and `turns` after it (by rank; null: dealt) |
| `ceremony` | an epoch of 4 seats with real ML-KEM keys: digests, `domains` (`[name, domainId, eid]`: two `he` domains with one roster), commitments, `seen` by seat, a `key_request` and a `label_request` with `kid` and `lid`, derived seeds of subset 0 |
| `box` | `cases` with 1, 3 and 40 seeds: `coins`, `ss`, `box`, `box_hash`, and a box to refuse; `refused_ek`: a key that `box_seal` refuses |
| `windows` | a day of four windows: `lids`, `lid_of_other_length` (window 2 with half the `windowMs`), `window_seeds[rank][window]`, `parts[rank][window]`, `leaves[seat]` and `roots[seat]` (before padding, by rank and then window); for window 2 `proofs[rank]` under the roots of the first `f + 1` members (`place`: index of the leaf), the `public_key`, and `opened`, the digest once it is open; Merkle roots over 1 to 9 leaves |
| `lkem` | the label's `request`, keys from seeds, `u, e1, e0`, `coins_after_u` (bytes of the stream read by then), `ct`, `k`, `box_id`, and two `ct` that must not open (one of them decrypts to the right `m`) |
| `bounds` | `threshold`: `nu_max`, `b` (`null`: no room) and `possible` (§8.1) for each set, `n`, `dmax`; `single`; `rules`: each rule on large inputs, with saturation (values only: whether an operation would be refused is not asked); `fits`: the largest `ν` that is not refused, by set and level; `messages`: `[μ, signed, len]` of inputs and after operations, and `decoded_t16`: `[μ, signed, len, accepted]` |
| `deltas` | `[x, δ]` of the one rounding for each modulus it divides by, with its edges |
| `b12_n4`, `b12_n7` | key parts with their digests, public key, two encryptions with coins, every operation on `ct0` (and `ct1`; the second `mod_switch` is of `ct1`), then shares (`shares[rank][prime][index in j]`) and the combined values |
| `b13_n4` | both rounds with their digests, `rkg1_sum_digest`, the key and `relin_key_digest`, `tensor` (`d0, d1, d2`), `mul` at levels 5 and 4, two primes dropped, shares, values, and a `job` (laid out as the section `job`) with a dot product and an input left out |
| `single` | `items`: §13.6 with `t = 2^16` and `2^32`: `sigma`, `SecretKey`, query, blocks of items, answer, scores; `b13`: a person's key of that set with its relinearisation key |
| `matching` | §10.4, always over the real ring. `shapes`: the record's `bytes`, and `x`, `room`, `flood` (`X`, `R`, `B`). `refused_shapes`. `flood`: `value` for `b` from `PRFX(key, "match-flood", u16le(k))`; `rejected_first`: its first draw was above `2b`. `cases`: `shape` is an index into `shapes`; `q` in its own order, `items` one after the other; each answer with its item `i`, `k`, `F` (`flood`), and the `score` and `noise` that A opens. `refused_queries`, each under `shapes[shape]`, from the keys and queries of `cases`; the other key has the `seed` SHA-256(`chronolog-he-ref/v1/match/other`) and encrypts the same `q` with the same `enc_seed`, and the unknown field is `x: 0`. `crafted`: the pair `(0, 1)` as a query to the items of case 1; `plain_product_would_show` holds the first four entries of them, worked out from the whole product divided by `s`, which is why one coefficient is extracted. `tally`: `out` is null where it is refused. `t`, `score` and the tallies are numbers, `x`, `room`, `flood`, `b`, `value` and `noise` decimal strings |
| `predicates` | bytes, `predid`, and plaintexts with the verdict |
| `seal` | `SealInput` and the 128 bytes of stdout |
| `reseal` | four seeds of an old label sealed to a new one: `requests` (old, new), `m`, `payload`, `digest`, and what it opens to |
| `job` | a job from its row to its result: `inputs` with plaintext, predicate, coins, `ok` and their row (`Contribution`), the second left out; `path`, `job_ref`, `header` and its digest; `outputs` in the order of the header; `share_bytes[rank][output]`, `share_digests[rank]`, `values`; the `HeHeader`, `HeShare` (with its content) and `HeResult` of seat 2. `refused`: jobs over the same inputs, with `ok` for each, that `he-eval` refuses; `what` is for people, and no reason is to be compared. `named`: the job with its plaintext by the `name` of `content`; but for `job` its header is the same. `paths`, and for each of `prefixes` those that it `takes`, in order; its `inputs` is the canonical CBOR of the map that stands in a `Job`, with `prefix` and maybe `begins`. `absent`: a job of three inputs, `rows` holding the first and the last; for the second each of `cases` has a `row` that is no `Contribution` (null: there is none). All have the one `header`, with `inputs_digest` over 32 zero bytes for it. Proofs are not made: `ok` stands for one that held |
| `records` | `good`: canonical bytes by record (`Name/variant`); `refused`: bytes that a reader must refuse, and why. `PublicKey`, `Ciphertext`, `Plaintext`, `RelinKey`, `Predicate` and `SealInput` stand in the sections above |
