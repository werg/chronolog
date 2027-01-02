# The engine for split data

Package 3B of [PRIVATE_COMPUTE_PHASE2-4.md](../../../docs/PRIVATE_COMPUTE_PHASE2-4.md) §7. Seats that each hold a share compute a circuit, and none of them learns anything but that it went
well. `rep3-v1` is for three named seats of which one may cheat, `gr32-v1` for exactly `2t + 1` drawn ones of which `t` may.

```sh
./check.sh                            # lint, tests, and each rule taken out once
AENEAS=… AENEAS_LEAN=… ./prove.sh     # the laws, over src/steps.rs itself
./prove.sh math                       # only what doesn't speak of the Rust (the two variables too)
```

**Nobody from outside has reviewed it.** Before that it is for one's own data alone (§9 of the plan). [GATES.md](GATES.md) is for whoever makes circuits, and
[bench/split](../../../bench/split/README.md) measures.

## How it is used

`Seat::three` or `Seat::drawn` takes the circuit, the seat's place, a `context`, a seed and the seat's shares. Then `step(messages in)` gives the messages of the next round, the shares of the
outputs, or a stop. There is no network, clock or random source in it. With its seed and what it got, a seat can be played again and says the same.

What the caller has to do:

- **Seal each message for its seat,** with request, attempt, round and a count bound to it. The engine doesn't look who sent something.
- **A new seed and a new `context` for every run.** With an old seed and anything else new, a seat gives shares away.
- **After a stop, say that it stopped and no more.** A seat that stops tells no reason to the others, and no output goes out.
- Give the output shares to whom the output is for, sealed. `open_three` and `open_drawn` refuse shares that don't fit together. Erase memory afterwards: nothing here does.
- **For drawn seats, add a cover to the inputs** (`COVER`): shares of 45 random words and 2,880 random bits, new for each run. Without it a run is as good, but if it fails nobody can be named.
- **Before drawn seats show each other what came out, mask it** (`masked`). Then all `2t + 1` shares lie before each of them, `open_drawn` takes them only if they fit together, and what each honest one
  opens is the same and right, whatever `t` of them send: the others alone say which polynomial it is. Where they don't fit, `misfits` says whose are off, for up to `t / 2` of them. For that the owner deals random numbers for the outputs beside its inputs (`dealt.rs`).
- At the end one honest seat can finish while another stops, if a liar keeps back its last message from one of them. What was finished is right all the same.

## How it works

| | `rep3-v1` | `gr32-v1` |
| :-- | :-- | :-- |
| A product | each seat sends its masked part to the one before it | shares of `xy + r` go to a seat that opens them and tells all. Who opens changes with every number |
| `split` | the bits of the three parts are shared already: two adders | open `x + r`, take `r` away bit by bit |
| `join` | `a + b − 2ab` twice | open `b xor ρ`, and turn a random bit that is there as a word |
| Made ahead | nothing | hidden random elements, and random bits |

**The check** comes after the round in which 2^15 products are together, and after the last one. It makes one claim of all products with random factors, folds it in two until one is left,
shows that under a mask, and opens one element that has to be 0. In it is everything that was opened since the last check. Then the seats compare a hash of what they saw opened, and that says in
the same message whether the check was good: one bit for everything.

**Drawn seats open each input under a mask first** and go on with what was opened less the mask. Each check has nine numbers for words and nine for bits that are products of nothing. Both are there so
that `audit.rs` can find out who lied: a seat plays its part again and says sums about the failed check, by who sent, got and dealt what, that fit together if all were honest. `../engine-life`
compares them.

## What holds, and why one may believe it

This says what each check is for. **When this was written none of them had been run.**

**Stated about the Rust** (`proof/EngineProof.lean`, over what Aeneas makes of `src/steps.rs`, for every kind of word that the shares' proof has):

| Law | Theorem |
| :-- | :-- |
| Three seats' messages are parts of the product, and a lie only adds a number | `three_multiply`, `three_lie` |
| Opened among three is what both others say | `told_says` |
| Drawn seats: whatever each honest seat was told, they hold shares of one word, which is the right one plus a number that follows from the lies. Without lies it is the product | `kept_stands`, `opened_stands` |
| `root` gives a solution or nothing, and a random bit is 0 or 1 (64 bits) | `root_says`, `random_bit_is` |
| `blend` is xor with a known bit, and `near` is `a + b l` | `blend_says`, `near_ok` |

**Proved as mathematics** (`proof/EngineMath.lean`), and not tied to the Rust by a theorem:

| Law | Theorem |
| :-- | :-- |
| A wrong claim makes the sum right for at most one in `\|T\|` factors. A wrong sum survives a fold for at most two of them, whatever was sent | `sum_rarely`, `fold_says`, `fold_rarely` |
| What is shown at the end says nothing of the factors | `last_hides` |
| `t + 1` honest dealers make `t + 1` sums uniform | `mixed` |
| What is sent for a product says nothing to `t` seats. Nobody knows which bit a random bit is, and it can be made from shares | `opened_hides`, `bit_hidden`, `bit_shared` |

With `T` the `2^45` elements that the check draws from, `f` folds let a wrong segment through with a chance below `(2f + 4)/(2^45 − 1)`: about `2^-40`. That sum is **reckoned by hand** from the
two lemmas.

**Only tested:** the loops around these steps: weights and messages, levels, adders, folding, `cost`, the ring of degree 45, and that `root` finds a root wherever there is one. `tests/right.rs`
compares both schemes with the plain circuit, `tests/lies.rs` has a liar at each message, and `tests/ends.rs` goes from a dealing to the masked outputs. `check.sh controls` takes rules out one by one.

**Only argued, from literature or here:**

- **That a whole run shows nothing** against a liar who chooses each message after what it saw (a simulation). For the products it is the argument of Araki and others 2016 and of Damgård and
  Nielsen 2007, for the check that of Boneh and others 2019 and Goyal and Song 2020, carried over to this ring by us. We found nobody who did that before.
- Factors made of an opened random element by HMAC-SHA-256 are as good as random, and streams from keys too. SHA-256 finds no two texts for one hash.
- `Y^9 + Y^4 + 1` has no factor modulo 2 (a test goes through all), so two different elements of `T` differ by a unit.
- Whoever gets an output learns nothing from the shares of it but the output. They aren't made random again before they leave, so an asker who also has `t` seats sees a polynomial that came out of
  the last gate. After a product or a split that is random. After `Lin` or `Low` of inputs alone it is a sum of the dealers' own.
- **What `audit.rs` says shows nothing.** What a dealer dealt for a check has a mask that it dealt for nothing else, and the owner's cover hides the sum of its shares. That such a mask makes a sum uniform
  is proved in `../engine-life/proof/LifeProof.lean`, as mathematics. That the engine puts one in every place where it is needed is read from the code.
- The compiler and the processor take the same time for all numbers. No branch and no memory access in the source depends on a share, a seed or a hidden word.

## The three rules of §2.4

- **Nothing that could be compared.** `Group` can't be made with any count but `2t + 1`, and nobody is sent one thing twice before the check. `tests/lies.rs` plays the attack of Brüggemann and Schneider
  with one seat too many, where the liar reads a hidden word, and shows that with the right count its messages fit every word.
- **One bit.** `Stop::Check` names nothing. `Stop::Message` names who sent a message of a wrong length, which says nothing of what is hidden.
- **No stop that depends on a secret.** Nothing is garbled and nothing transferred obliviously. And a rule of our own: **random bits are checked before the first is used.** With a wrong one the
  word under it shows through, and a check at the end would be too late.

## Where it differs from the plan

- **Random bits need no 66-bit numbers.** In place of the root of `a²`, `u² + u` is opened. It has two solutions at every width, and which one is `u` is the bit.
- **Bit `i` of a `split` or `join` is made modulo `2^(k − i)` only,** in whole bytes. So a `split` of 32 bits sends about 1.4 KB and one of 64 bits 4.7 KB for 27 seats **[calc]**, where the plan had 2 and 8.
- **`join` takes two rounds among three seats,** not one.
- Pairs of degrees `t` and `2t` are one random sharing of degree `t` and one sharing of 0 of degree `2t`. The second costs no message.
- **One proof for each width.** Shares modulo `2^8` are none modulo `2^64`, so products of different widths can't be folded together.
- **The seats compare what they saw.** The plan doesn't name it. Who opens can tell two seats different numbers so that all products are right (`two_tales_can_fit_one_word`).
- A check at 2^15 products, and not at 2^20: all of a segment's factors stay in memory.
- No repeated bodies in circuits, since the compiler writes none.

## What was changed in the shares

`dealing::stream` is public, and the large ring of `tower.rs` is a `Word` too. Both are behind features, so what is proved about that crate is as it was.

## Not here

Sealing and carrying (3D), who lied, who takes whose seat and new shares (`../engine-life`, 4C), and the comparison with a second engine (3G). `engine.wasm` is built from `../engine-life`,
which has this crate in it.
