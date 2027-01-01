# Shares of hidden words

Package 3A of [PRIVATE_COMPUTE_PHASE2-4.md](../../../docs/PRIVATE_COMPUTE_PHASE2-4.md) §7: the ring, both sharings, dealing, its check, opening and resharing.

```sh
./check.sh                                    # vectors, clippy, tests, the build for WebAssembly
AENEAS=… AENEAS_LEAN=… ./prove.sh             # the laws, over src itself
./prove.sh math                               # only the files that don't speak of the Rust (the two variables too)
pnpm verify:crypto --require-tools            # specs/crypto/split_dealing.pv among others
```

## What holds, and why one may believe it

This says what each check is for. `check.sh`, `prove.sh` and `verify:crypto` say whether it holds. On 2027-01-02 all three passed.

**Stated about the Rust** (`proof/SharesProof.lean`, over what Aeneas makes of `src` without features), for `u64`, `u128` and `Bits` alike:

| Law | Theorem |
| :-- | :-- |
| The product is the ring's, the inverse is one | `mul_ok`, `inverse_ok` |
| Any `t` shares say nothing: for each other word one shift of what was drawn leaves them as they are | `few_say_nothing` |
| `t + 1` shares give the word | `enough_give_it` |
| What is opened lies on one polynomial, or nothing comes out | `opened_says`, `opened_is_one` |
| New shares are of the same word and of the new degree, if each holder dealt its own share | `renewed` |
| A line of the check is the sum that the bound below is about | `lines_are` |
| Three seats: one seat's two parts say nothing, no two seats get different parts of one dealing, opening is the sum | `one_says_nothing` (over `parts`, whose third is what `last_ok` shows of the Rust), `one_dealing`, `three_open` |

**Proved as mathematics** (`GaloisRing.lean`, `Sharing.lean`): the ring is one; any two of its 32 points differ by a unit; a dealing in which one word is wrong passes for
at most 1 in 2^64 of the coefficients; what `t` seats saw before a resharing and `t` after it says nothing. The last is about honest dealers, and isn't tied to the Rust by a
theorem of its own.

**Proved in ProVerif,** with ideal hashes, streams and KEM: the input stays secret though one seat of each attempt is the attacker's, and the boxes and names bind.

**Only tested:** all behind the features. That is the streams, the coefficients, `lines`, `right`, `nothing_over`, `Renewal`, the bytes of a dealing, and the ring of degree 45.
The vectors come from `ref/shares.py`, which shares no code with this.

**Assumed:** SHA-256 finds no two keys for one name, HMAC-SHA-256 is a random function, the compiler and the processor multiply in the same time for all numbers.

## Where it differs from the plan

- **Resharing has a second check.** The plan's shows that the new shares fit together. A holder who deals another number than its share passes that, and the word changes.
  `excesses` are 0 just if each dealt its own share, and `nothing_over` checks them. That takes `2t + 1` holders, and covers that are sums of what all of them dealt.
- The header of a dealing among three counts words and lanes of 64 bits apart, where the plan has one number.
- Streams are HMAC-SHA-256 in counter mode (NIST SP 800-108), since HKDF ends at 8,160 bytes. The body's key is one HMAC of part 3's key, its nonce is zero, and the
  body is bound to draft, owner and attempt.
- A key's name has the draft and the part in it, not the owner or the attempt. So **every attempt needs three new keys.** With old ones two seats of two attempts have
  all three, as the negative control in `tools/verify-crypto.ts` shows.
- Sealing isn't here. ML-KEM-768 and AES-256-GCM are `@chronolog/crypto`'s.
- The points are the sums of powers of X with coefficients 0 and 1, not Teichmüller's. Their differences are units as well.

## What to mind

- With exactly `t + 1` seats any shares fit together, and nobody's mistake is seen.
- The coefficients come from a closing after the dealing was final. Whoever knows them before can deal wrongly.
- The 64 lanes of `Bits` have the same coefficients. The bound holds for each lane's mistake, since a wrong lane is a wrong word.
- `same`, `is_word` and `opened` are for opened values. Nothing here erases memory.

Not here: a container for dealings to a drawn group, and the engine's multiplication. Nobody from outside has reviewed any of it.
