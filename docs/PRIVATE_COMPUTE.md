# Private computing: runs that nobody who executes them can read

Status: design, 1 January 2027. Nothing here is built. No cryptographer has reviewed it. **[est.]** marks an estimate, **[lit.]** a result of the literature (sources in §17), **[ours]** a composition of our own that needs review before anything of value rests on it. It builds on [HOMOMORPHIC.md](HOMOMORPHIC.md) (keyholders, rounds, a person's own BGV key) and does not change it. Phase 1 is worked out in [PRIVATE_COMPUTE_PHASE1.md](PRIVATE_COMPUTE_PHASE1.md) and phases 2 to 4 in [PRIVATE_COMPUTE_PHASE2-4.md](PRIVATE_COMPUTE_PHASE2-4.md), which decide where they differ from this in detail.

The owner's words that set it: "we want a generalized compute system first and foremost"; "the idea of homomorphic encryption is that the executor's operator can *not* see your data — we do want a private system ... otherwise we use a trusted server"; "the split data setting is acceptable though we need to think about how to robustly distribute it"; "the goal is to cheaply be able to have the ongoing ledger perform coordinatable tasks for me"; "this should be natively integrated with the computational capabilities that chronolog offers, including the OS".

---

## 1. In short

- **No second job system.** A private run is a Chronolog run: a derivation node, a WASI process, a command of Chronolog OS, with the same run id, the same claims and challenges (docs/DERIVATIONS.md) and the same content. What is new is *where and how* it runs: a **run request** that names the run, with a field `runs`, which everybody signs (§3).
- **Three ways to run, named in what people sign:**

  | Mode | Who can read the data | Speed against native | Programs |
  |---|---|---|---|
  | `split` (private) | nobody, unless more than `t` of `n` drawn executors collude | 10 to 1,000 times slower, mostly waiting on the network | any program without secret-dependent branches or addresses (§5) |
  | `keyed` (private) | nobody; executors hold only ciphertexts | 10^3 to 10^6 times slower | linear algebra (BGV, B12); any logic, at about a tenth of a second for each gate on a bit ([HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md)) |
  | `trusted` | the one server that the user named, in plaintext | native, GPU | anything, AI model calls and outside services included |

  `strict` stays what HOMOMORPHIC.md builds: keyholder rounds for ballots, auctions and sums that money rests on.
- **Default:** `split` for general private work and for anything that several people's data meet in; `keyed` for linear work on one person's data, and wherever the owner wants no group ever to hold shares; `trusted` only when named by the user, never entered by itself.
- **Correctness is one system for all modes:** a run is accepted unless challenged; random runs are checked again; a wrong result that re-execution shows is a fault with a bond lost and the executor excluded; the run is redone by others (§8). **A privacy breach is silent.** Reputation cannot see it, and no bond pays for it (§8.3).
- **Standing tasks** (run every hour, or when a row changes, with a budget and a bounded power to act) cost about 32 bytes on the log for a run that does nothing, and one ordinary entry for a run that acts (§9).
- **Private matching:** the owner's two-party protocol (§10) works with no keyholders *when both follow it*. Against a cheating asker it works too, if the answer is one extracted coefficient flooded to the edge of the budget: then any query, however malformed, yields at most `log2 t` = 24 bits. Sent as a whole ciphertext, one crafted query reads nearly all of the other side's vector.
- **Against being targeted, the user holds levers (§12):** the reconstruction threshold and group size, a seat of their own whose share is needed, host diversity, and how long a group is kept. A standing task keeps its group, because each redraw is a new lottery for the same secret. **Global collusion of a large part of the pool is not defended.**
- **Collusion tolerance is a parameter of the run** (§12.7): how many colluders and dropouts it withstands, with domain defaults and minimums. It is signed and never lowered by a redo or a replacement. Everybody who looks can learn it. So a domain can offer one for all, and then it says nothing of who asks (§12.8).
- **Every admitted person's devices execute by default** (§6.7), phones included. They take private modes only, never plaintext, are drawn per person, and work under a name used for nothing else.
- **The commissioner can stay unrecognisable (§13):** paid from hidden coins, asked with a one-use key through the relay, refunded to a sealed name. What still identifies them is listed there.
- **Build first (§15):** the run request with `runs`, sealed inputs to one executor, optimistic checks and bonds in Chronolog and the ledger, and `trusted`. Then `split` with three named executors on an engine of our own. Then `keyed` matching and scoring on B12, which exists. TFHE-style logic last.

---

## 2. What Chronolog has, and what is missing

Read for this design (paths in Chronolog unless said otherwise):

| Piece | What it gives | What it lacks for this |
|---|---|---|
| `chronolog-drv/v2` (docs/DERIVATIONS.md) | a pinned `fn`, `profile`, inputs (private ones salted and sealed to a key group and epoch), limits; `drvHash → output` | a way to say *who* runs it and how privately; inputs sealed to one executor rather than to a whole key group, whose new readers get every past epoch |
| Run records (chronolog-os `docs/VERIFIABLE_COMPUTING.md`, `run-record.ts`) | a run id that leaves nothing open; `chronolog run check` re-runs it: confirmed, refuted, incomplete | nothing private: the record shows what the run read |
| `wasi-proc-v3`, process trees (docs/WASI_PROCESSES.md, JOB_ENGINE.md) | resumable steps with fuel counts as step ends, checkpoints over 4 KiB Merkle pages | an executor that is not the owner's device |
| `$builders` (packages/materializer `std/programs/builders.mjs`) | claim → challenge → vote → upheld or refuted; `distrust`, `revoke-role`, `pardon` | execution claims, bonds, deadlines (`ctx.before` of docs/FINALITY.md gives sound ones), random selection of what is checked, choice of executor, reassignment. `spot-check` there is an m-of-n quorum, not sampling |
| `/dev/http` (docs/PROC_HTTP.md) | a request fetched by the asker's own device, a receipt that replicas share | a fetch while the owner is away; any check of the receipt |
| Keyholders (HOMOMORPHIC.md §5) | a ceremony of replicated seeds among `n = 3f + 1` seats, boxes opened on complaint, settlement by `f + 1` equal posts, epochs and erasure | products, comparisons, general programs (§5.4 lists them) |
| Presence and the draw (ledger Spec 10 §5, §6) | an unpredictable seed each hour, one place per person, groups cut from those present | use for anything but votes |
| Persons (ledger Spec 13 §5) | a mark for "one place for each human" under a name that nobody connects with the person | — |
| Ledger `compute`, `compute_sla` (Spec 23) | a bonded provider, escrow, challenge window, slashing, bond growing with slashes | the verdict is one `arbitrator`'s word; silence pays the provider; an expired job records no fault; no reassignment |
| Ledger `jobs`, `agent` `Subtask`, `results.ts` | a to-do list; a subtask with a verifier and deadline; checkers who re-run and sign `result/<run>` | bonds, selection, pay for checkers |
| Ledger `watch` (Spec 07) | post → ask → answer → strike, decided by re-executing one step, with bonds on both sides | judges only the book's steps |
| Ledger `solvers` | sealed bonded offers, turns, the next one steps in when one misses | general use |

**Nothing fires by itself anywhere.** Time is an entry's `atMs`, and a condition is checked when somebody submits an entry (§9.2 answers it).

**Docs that disagreed**, settled by the code: private domains do run derivations (PROC_HTTP.md line 115 is out of date), and threads are built (WASI_PROCESSES.md line 272 is out of date). Rights and powers are being redone now (docs/POWERS.md, docs/RIGHTS_IN_PROGRAMS.md); §3.4 is written against powers and adapts to whatever lands.

---

## 3. One run, several ways to run it

### 3.1 The run stays what it is

The function, its inputs and its output do not change with the mode. A run id is the hash of the run record, as now. **The mode is a property of the execution, not of the function.** So the same run can be done by a trusted server today and by a split group tomorrow, and the two outputs are compared bit for bit.

Two forms of a program are one program:

- `split` and `keyed` cannot run Wasm instruction by instruction on hidden data at any useful speed. They run a *compiled form*: a circuit. **The compilation is itself a derivation** (`fn_circuit = derive(compiler, fn)`, profile `wasi-cas-v1`, pinned compiler), so anybody can check that the circuit came from that Wasm and nothing else.
- A compiled form has a `profile` of its own: `circuit-rep3-v1` (split, §5), `he-bgv-b12-v1` (keyed, linear), `circuit-keyed-v1` (keyed, logic). Its output must equal the Wasm's output on the same inputs. A test that runs both on public inputs is part of the compiler's release.

### 3.2 The field `runs`

It stands in a **run request** (`chronolog-run-request/v1`) that names the run, and in the task record of a standing one (§9). It is *not* in the derivation node or the run record: their hashes are the memo key and the run id, which must be the same in every mode (§3.1). A step of a process is a run record already, so it needs no request of its own kind. Phase 1 has `mode` and `executor` alone; each later phase adds its fields.

```text
runs = {
  mode:      "trusted" | "split" | "keyed" | "strict"
  trusted:   { executor: id }                                  only for trusted: whom the user named
  split:     { n, t, draw: "presence" | [ids], domains: min }  §6
  keyed:     { key: "own" | "task", scheme: "bgv-b12" | ... }  §7
  leak:      [ ... ]                                            §11: bucket, sketch, dp; empty by default
  levers:    { withstand: {colluders, dropouts}, own, diversity, keep, pad }   §12: n, threshold, protocol follow
  anon:      true | false                                       §13: the commissioner stays unrecognisable
  check:     { window, spot, bond }                             §8
  deliver:   [ readers ]                                        who gets the output: the asker, a program, a row
}
```

- `runs` is hashed into the request's id. **A request in another mode is another request.** Its sealed inputs are bound to that id (the sealing of §6.4 names it), so they are noise under any other.
- **Run id and output hash are salted in a sealed request.** As plain hashes they would confirm a guess of the input.
- **A mode is never lowered by anybody but the person whose data it is.** A device keeps a floor for each kind of data (default: no `trusted` without asking). It refuses to seal an input to a request below its floor, and shows the mode before it seals. A program that wants a weaker mode writes a new request, and the device asks again.
- **Every claim names the mode it was executed in.** A claim in another mode than the request's is refused by the same reducer that takes claims today. So a user can see afterwards at which mode their data was treated, from the log alone.

### 3.3 What a user types, what a program calls

In Chronolog OS. `chronolog run <program>`, `every` and `serve` are new; so far there are `run export` and `run check`.

```text
chronolog run ./score.wasm --in prefs.bin                       # on this device
chronolog run ./score.wasm --in prefs.bin --private             # split, the default private mode
chronolog run ./score.wasm --in prefs.bin --private keyed       # under this device's own key
chronolog run ./score.wasm --in prefs.bin --on <server>         # trusted: this named server sees it
chronolog every 1h ./watch-prices.wasm --in portfolio.bin --private --budget 2 --may pay:<account>
chronolog run check run.json                                    # as now; for split and keyed it checks what it can (§8)
```

- `--private` on a program that the checker of §5.3 refuses says so and names the line. It never falls back to `--on`.
- A program calls the same through its imports: `chronolog_proc.spawn(fn, inputs, runs)`. A run that wants its child private has to pass `runs` on; a child can't be less private than its parent, or the parent's floor.
- `chronolog every` writes a standing task (§9). `--may` is the bounded power it acts with (§9.3).

### 3.4 What goes where

| In Chronolog | In the ledger |
|---|---|
| run requests with `runs`; claims that name their mode | bonds, pay, penalties: one contract over run requests that replaces `compute`, `compute_sla` and the agent's `Subtask` (§8.5) |
| sealing inputs to executors (§6.4), and to a group's shares | what a standing task may spend and to whom: an account's rights or powers |
| the draw of executor groups, from presence (§6.2) | the mark for one place per person (Spec 13) as a requirement of a group |
| claims with a deadline, random spot checks, execution claims challengeable on the log (extending `$builders`) | reputation counters that act on bonds and eligibility |
| the compilers as pinned derivations; profiles `circuit-rep3-v1`, `he-bgv-b12-v1` | — |
| executors as a role of Chronolog OS: `chronolog serve --executor` | — |
| the opening of named outputs by keyholders (HOMOMORPHIC.md §9, one more kind: a decision) | — |

**Refactors this asks for:** `$builders` takes execution claims with an on-log challenge, not only build and publication claims. `compute` and `compute_sla` lose their `arbitrator`; a dispute is decided by what the market's checkers got when they ran the request again (§8.2), and silence no longer pays. An expired job is a fault. Salted inputs keep their key groups for members, and gain a second form sealed to one executor or one share (§6.4), because admitting an executor to a key group gives it the whole history of the group.

---

## 4. Which mode for which work

| Work | Default | Why | Cost against native **[est.]** |
|---|---|---|---|
| Arithmetic and logic on private data, one person or several (rules, limits, matching, an auction beyond sums, a fund's risk check) | `split` | general; no proof by the user; cheap compute | ×3 compute, plus about one network round trip per layer of multiplications (§5.5) |
| Scoring, search, similarity, sums on one person's data, with the person online | `keyed` BGV | no group at all; B12 exists | one `mul_plain` scores `N/d` items: 8 items of 512 dims for about 1 ms, and 53 KB for each item's answer (§10) |
| Comparisons and branches on one person's data where no group may ever hold shares | `keyed` logic ([HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md)) | nobody but the key's holder, or `f + 1` keyholders for a task key, can read | a 64-bit comparison some 3 to 10 s on one core with what is built **[est.]**; 22 ms on 8×H100 with TFHE-rs [lit.] |
| Ballots, tallies, auctions with money | `strict` | the keyholders' rounds: checked inputs, guaranteed output | milliseconds and kilobytes (HOMOMORPHIC.md §8.6) |
| AI model calls, outside services, large native or GPU work | `trusted`, if the user says so | private modes are too slow (§7.4) or impossible: an outside service sees its query anyway | native |

---

## 5. Split: what runs, and how one writes it

### 5.1 The protocol

**Three parties with replicated shares, honest majority, secure with abort** [lit.]: each value `x = x1 + x2 + x3` over `Z_2^64`, party `i` holds two of the three parts. Additions are local; a multiplication costs one ring element per party and one round (Araki et al. 2016). A dot product of any length costs the same as one multiplication. Malicious security with abort comes from checking multiplications afterwards (Lindell–Nof 2017, Chida et al. 2018, Abspoel et al. 2020). **What runs is an engine of our own** in Rust, as one module for servers, browsers and phones ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §2). MP-SPDZ implements the three-party protocols as well, and is what our tests compare with. It has no way to run in a browser or on a phone, names no cheater, and has nothing for many parties over `Z_2^64`.

**For larger groups:** Shamir sharing with `t < n/2`, where a multiplication costs each party about the same whatever `n` is (Damgård–Nielsen 2007; ATLAS, Goyal et al. 2021) [lit.]. Those are given over fields, and Wasm counts modulo 2^64, where even numbers have no inverse. So ours is over the Galois ring `GR(2^64, 5)`, which has room for 31 seats ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §5.3). Multiplying stays cheap there. Comparing costs each seat some 2 to 8 KB a number (calculated), against some 50 B among three.

### 5.2 What a program must avoid

A circuit does the same work whatever the data. So a `split` (and `keyed`) program must not:

- **branch on a secret.** Both arms are computed and one is selected. Fine for small arms, expensive for large ones;
- **index memory by a secret.** A secret index is a scan over the array (cost linear in its length), or oblivious RAM (polylogarithmic, with large constants);
- **loop a secret number of times.** The bound is public; the loop runs to it;
- **grow with secret sizes.** Lengths and shapes are public;
- **use floats.** Fixed point, with truncation by protocol. Division and square roots are iterative and cost tens of multiplications;
- **call out.** No `/dev/http`, no clock, no randomness but what the protocol gives.

What is left is a great deal: linear algebra, comparisons (about `log2` of the bit width in rounds), sorting networks, fixed-size tables, neural networks of modest size.

### 5.3 How a developer writes one

1. **One source, with secrets marked.** A Rust crate `chronolog-secret` gives `Secret<u64>`, `Secret<i32>`, fixed point, and `select`, `lt`, `eq` in place of `if`. In `trusted` and on the owner's device these are plain values, and the program is ordinary Wasm.
2. **A checker over the Wasm**, in the discipline of CT-Wasm (Watt et al., POPL 2019 [lit.]: secret types, no secret-dependent control flow or addresses, a verified checker). It finds every line that would leak and refuses the program for `split` and `keyed`.
3. **A compiler from checked Wasm to a circuit**, as a pinned derivation: loops unrolled to their public bounds, selects for branches, the circuit emitted as the few gates that our engine takes ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §5.2). **[ours]**: a compiler from constant-time Wasm to circuits is our own work.
4. **Same output, tested.** The release of a program runs Wasm and circuit on public test inputs and compares.

### 5.4 Which programs run unchanged where

| | unchanged | after marking secrets | not at all |
|---|---|---|---|
| `trusted` | every Wasm, WASI process and OS command; native and GPU | — | — |
| `split` | — | programs that pass the checker | calls out, secret sizes, long secret loops in practice |
| `keyed` BGV | — | linear functions with public weights | anything else |
| `keyed` logic | — | programs that pass the checker, at 10^3 to 10^6 times the cost | same as `split` |
| `strict` | — | sums, weighted sums, the four kinds of HOMOMORPHIC.md §8.2 | products of two people's numbers, comparisons, a one-bit answer, any program |

**What the strict design cannot do** (HOMOMORPHIC.md §2.2, §13.7), and `split` can: a product of two people's hidden numbers, a comparison, a threshold ("under the limit or not") without the sum, an argmax, a whole auction clearing with only the price out, a matching score between two people that nobody sees, any program with logic. A keyholder roster could run `split`'s protocol as well (§6.6).

### 5.5 Cost **[est.]**

- **Compute:** about three times native arithmetic for a group of three, plus the checks.
- **Rounds:** about one network round trip per layer of multiplications. A 64-bit comparison takes about 6 to 8 rounds, so 0.3 to 0.4 s across continents and milliseconds in one region. Throughput is large: billions of AND gates a second on a LAN [lit.].
- **AI inference:** about 20 s per token for GPT-2-base, semi-honest (PUMA, Ditto), and some 5 minutes per token for LLaMA-7B [lit.]. So model calls stay `trusted` (§7.4).

---

## 6. Split: distributing it robustly

### 6.1 How large a group

Privacy fails if more than `t` of the `n` executors collude. With executors drawn independently and a share `p` of them dishonest (calculated):

| group | `p = 0.01` | `p = 0.05` | `p = 0.10` | `p = 0.20` |
|---|---|---|---|---|
| 3, `t = 1` | 3.0·10^-4 | 7.3·10^-3 | 2.8·10^-2 | 1.0·10^-1 |
| 7, `t = 3` | 3.4·10^-7 | 1.9·10^-4 | 2.7·10^-3 | 3.3·10^-2 |
| 11, `t = 5` | 4.4·10^-10 | 5.8·10^-6 | 3.0·10^-4 | 1.2·10^-2 |
| 21, `t = 10` | 3.2·10^-17 | 1.1·10^-9 | 1.4·10^-6 | 9.7·10^-4 |
| 31, `t = 15` | 2.6·10^-24 | 2.2·10^-13 | 6.9·10^-9 | 8.8·10^-5 |
| 21, `t = 6` (`< n/3`, output guaranteed) | 1.0·10^-9 | 4.9·10^-5 | 3.3·10^-3 | 1.1·10^-1 |

- **A drawn group of three is not private enough** for anything but low stakes: with one executor in twenty dishonest, one run in 140 lands in a bad group. Three is right when the user *names* three independent operators they trust not to collude.
- **Drawn groups: 31 with `t = 13` proposed as the default:** 27 compute, 4 may be away. Honest majority, with abort. The user sets the tolerance (§12.7).
- **Output guaranteed** needs `t < n/3` and costs more (about 1.5 times the group for the same privacy). The default is abort plus redo (§6.5), which keeps privacy and correctness and gives up only liveness for a while.
- **Liveness:** with Shamir, any `t + 1` holders keep a secret and can reshare it, but **computing needs `2t + 1` online**. So a group of `2t + 1` computes only with all present, and a dropout pauses the run until its seat is replaced (§12.7). With abort, one dishonest party can stop a run; each stop excludes at least one party (§6.5).

**Why not 21 with `t = 10`:** it computes only with all 21 online. If each is up 95 % of the time, independently, all are up 34 % of the time (at 99 %, 81 %). `31, t = 13` needs 27 and has them 98 % of the time at 95 % uptime, for a bad draw of 7.2·10^-11 at `p = 0.05` and 1.3·10^-3 at `p = 0.20` (calculated).

**`p` is the share among those who are awake, and that is more than among those enrolled.** Dishonest devices are always awake. With 5 % dishonest among the enrolled and 30 % of the honest awake, `p` is 15 %. So the risk that is shown is reckoned from the enrolled and the awake, and sleepy devices are a pool of their own ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §6.2).

### 6.2 Who is picked

- **Eligible:** every admitted person's devices by default (§6.7), standing like validators (Spec 10 §5) under a name of their own, hold **the mark of one place per person** (Spec 13 §5), put up a bond, and are not under `distrust`.
- **Drawn, not chosen.** The group of a run is the `n` eligible executors with the lowest `H(seed ‖ runs-id ‖ executor)`, where `seed` is the presence seed of the period **after** the request became final, if others rely on the result or add data of their own. *Somebody's own data need not wait an hour:* it goes to one of the groups drawn for the present hour, since an asker who picks friends gives away only what is theirs ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §6.3). With the later seed nobody, the asker included, knows the group when the request is fixed, so nobody can arrange for their colluders to be drawn (the arguments of Spec 10 §6 on seeds carry over: a chain that is too young takes no part, and `n` openers choose among `2^n` seeds at most).
- **Failure domains.** An executor declares its operator and hosting (a cloud, a region). A group holds at most `⌊(k − 1)/2⌋` of any one declared domain (§6.3). **This is a declaration, and nobody can check it.** One cloud hosting all of a group can read all of its memory; that is a collusion of many through one host.
- **Reputation decides eligibility, not weight.** A counter of faults and completed runs raises the bond (as `compute` does with slashes) and bars below a line. Weighting the draw by stake would let the rich fill groups.

### 6.3 Who could still read together

**One operator posing as several executors is ruled out in a normal Chronolog ledger.** It is permissioned: admission gives one account per person (Spec 13), presence and the draw count per person (Spec 10 §5, §6), and executors are drawn per person, never per machine or per name. A person who acts under names (Spec 13 §5, PROOFS_BY_DESIGN.md §10) is drawn by the mark for "one place for each human", which no name can multiply. That holds only under two conditions: **the ledger admits people** (a ledger open to anybody gets no such guarantee, and §6.1's numbers are then meaningless), and **admission works** (a check that was fooled, or a list keeper that admits people who don't exist, PROOFS_BY_DESIGN.md §10.2 question 5).

What is left to design against:

- **Collusion among admitted people.** That is what §6.1 counts, and §12 gives the levers against it.
- **Different people hosted by one provider.** A cloud can read the memory of all its tenants, so seats at one provider are one seat for it. Each executor declares its provider and region, and a group holds at most `⌊(k − 1)/2⌋` seats of one provider, where `k` is the reconstruction threshold. **This is a declaration, and nobody can check it.** An executor shown to have declared falsely loses its bond and gets `distrust`.
- **Rented seats:** one person lets another's machine serve their seat. It breaks the rule of one place per person without breaking admission. Weak signs are latency, identical hosts, and keys used from the same address. What helps is a bond per seat that the renter risks, and a rule that a seat's key lives on the person's own machine. It cannot be fully detected.
- **Correlated outages:** a region or provider going down takes out many seats at once. That costs liveness, not privacy. Diversity helps here too, and Shamir groups continue with any `k`.
- **An adversary that corrupts executors after they were drawn** (adaptive), within the run's life. Short runs bound it. Hiding who was drawn until they have spoken (YOSO, Benhamouda et al., TCC 2020 [lit.]) would close it, at much higher cost. It is not in the first build. What is built says who was drawn by a name that isn't a person's ([phases 2 to 4, §5.7](PRIVATE_COMPUTE_PHASE2-4.md)): the names are in the log as soon as the group is, so a name can still be attacked while it computes, where somebody knows how to reach it.

### 6.4 Delivering shares

- **The asker's device splits each input** into `n` Shamir shares (or replicated parts for three). For three parties, two parts are 32-byte seeds expanded by a PRG and one part is full size, as Prio3 does (HOMOMORPHIC.md §8.3). With Shamir each share is full size.
- **Each share is sealed to its executor**: ML-KEM-768 to the executor's key, AES-256-GCM with a key derived from the shared secret, the request's id and the share's index. A share opens under that id alone (§3.2).
- **On the log:** the request (about 4 KB with its ML-DSA-65 signature), the hash of each sealed share, and for Shamir a commitment that lets the group check shares (below). **Off the log:** the sealed shares as content, *declared* by the entry, so that no run can be stopped by withholding them (the rule of HOMOMORPHIC.md §8.4).
- **Size:** a share is five times as large as the word, and `t` of the `n` shares can be seeds: `(n − t) · 5 · |x|`, and about 1.1 KB for each seat. An input of 100 KB to a group of 31 is 9 MB; one of 1 KB is 130 KB (calculated). For three parties it is `|x| + 3 · 1,120 B`.
- **Checking shares (post-quantum, no discrete logarithms):** the dealer commits to each share by hash. Members then check 64 combinations of all shares with coefficients 0 and 1, drawn after all are delivered, each covered by a random word that the dealer added. Each must lie on one polynomial of degree `t` and give a word. Each catches a bad dealing at least half the time, in any ring, so all of them miss one with at most `2^-64` **[ours]** ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §6.4). One combination would not do over `Z_2^64`. A member whose share does not open complains. The box is opened and judged by the program, exactly as HOMOMORPHIC.md §5.4 does for seeds. Either the dealer or the complainer is convicted.

### 6.5 Detecting cheating, naming it, redoing

- **During the run:** the malicious-with-abort protocols check every multiplication. A wrong message makes the check fail, whatever the data, except with probability `2^-s` [lit.]. The check says *that* somebody cheated, not who.
- **Naming the culprit.** Each message is signed (ML-DSA-65) and derived from shares and seeds. Proving which of two parties lied would mean opening their shares, which shows the input. So **the pair in dispute is excluded together** (dispute control [lit.]). Each dispute removes at least one dishonest party, but the next of the draw may be dishonest too. So the number of redos is a limit in the request, and after it the run fails and says so.
- **A dealer's bad share** is named by the box (§6.4), with no privacy lost.
- **Redo:** the same input, **freshly shared**, to a group in which the excluded are replaced by the next in the draw. Fresh sharings do not combine with old ones: shares of two dealings are independent, so dishonest members of the first and the second group learn nothing together unless more than `t` of them were in *one* dealing.
- **What a retry leaks:**
  - **Selective failure:** in these protocols an added error is caught whatever the data, so an abort says nothing about a secret [lit.]. That holds for additive errors; it does not hold for protocols with garbled circuits or OT, where an abort can depend on one secret bit. Stay with the former.
  - **A growing chance of one bad group:** `k` groups give `k` chances. With 21 and `p = 0.05`: 3.2·10^-9 after three. With three drawn parties: 2.2·10^-2. A run stops after `t` redos and tells its asker.
  - **Output released before the abort:** never. Outputs open only after all checks pass.

### 6.6 Surviving offline executors without the owner

- **Within a run:** Shamir with `t < n/2` *keeps* its values with any `t + 1`, and computes with `2t + 1`. If fewer are there the run waits, or a spare seat takes over. Replicated three-party aborts and redoes.
- **Long-lived secrets** (a standing task's portfolio, a fund's positions) outlive groups. **Resharing** (proactive, dynamic committees: CHURP, Maram et al., CCS 2019 [lit.]): `t + 1` old holders each share their share to the new group; the new group interpolates; the old holders erase. Nobody learns the secret, and the owner need not be there. Cost: `O(n^2)` messages of the secret's size, once per epoch.
- **What an adaptive adversary collects over time:** every epoch adds `n` people who once held shares. **Erasure can't be checked.** Whoever keeps old shares can sell them later, and `t + 1` shares of any one epoch open the secret of that epoch. So after `k` epochs the chance that a long-lived secret is exposed is at least `k` times one group's, plus whatever a market for old shares achieves. **Keep long-lived secrets in fewer epochs and larger groups (31),** and prefer `keyed` for them (ciphertexts need no resharing; §7.3).
- **The keyholders are such a group already.** Their ceremony (seeds, boxes, `f + 1`, epochs, erasure) serves groups of executors unchanged for three to ten seats. What they lack is the multiplication protocol, and HOMOMORPHIC.md §13.7 says why `f + 1` settlement does not give it with `n = 3f + 1`. **With abort it does** **[ours]**: a product term of two subsets is computed by their intersection, at least `f + 1` seats with at least one honest. Any wrong post contradicts the honest one and stops the run, and the term's value is never settled wrongly. With `n ≥ 4f + 1` every intersection has an honest majority, and the output is guaranteed.

### 6.7 Every admitted person's devices, by default

In the target L1 ledger **executing is on by default** for every admitted person's devices: phones, browser tabs, laptops, servers. One switch turns it off, and the ledger works with any share of people switched off.

**Tiers, by what a device has shown, never by what it claims:**

| Tier | Typically | May do | May not |
|---|---|---|---|
| **0: short and sleepy** | phone, browser tab | spot checks of `keyed` runs and of deterministic `trusted` runs' public parts; small `keyed` evaluations (a BGV `mul_plain` is a millisecond); seats in `split` runs that finish within minutes | hold shares of a long-lived secret; anything needing more than its caps |
| **1: hours** | laptop | the above; `split` seats for runs of hours; `keyed` logic on CPU | long-lived shares until it has shown uptime |
| **2: always on** | home box, server | long-lived shares and standing tasks; GPU `keyed` work | — |
| **trusted** | a server that registered *as a named trusted server*, with its operator shown | plaintext runs, **only for users who named it** | being drawn: trusted servers are never drawn, only named |

- **Default executors never receive plaintext.** `trusted` needs the user to name a server (§3.2). A drawn device gets shares, ciphertexts or public data.
- **Uptime decides long-lived roles, not participation.** Most runs are short, so tier 0 devices take part widely. A device reaches tier 2 by its record: the hourly presence bits it already writes as a validator (Spec 10 §5), or an uptime count over its executor name. A record is public, so it is kept under that name alone (below).
- **When a device sleeps:** a short run aborts and is redone (§6.5). A long-lived share survives in a Shamir group with any `k` online. A device that knows it will sleep (battery low, leaving Wi-Fi) hands its share over first, by sharing its own share to its replacement [lit.: share resharing]. One that vanishes is replaced by resharing from the others (§6.6).
- **Resource limits, set by the device and changeable by the person:** only while charging (phones), only on an unmetered network, at most one core and a share of it (default 25%), a memory cap (default 256 MB on phones), a storage cap for shares and content, and never while the person is using the device heavily. The OS's battery and network signals decide. A browser executes only while its page is open.
- **Sandboxing strangers' programs.** In `split` and `keyed` a device runs a compiled circuit through a fixed engine (the MPC library or the HE library), never a stranger's code. That is the main reason default executors take only private modes. Checks of `trusted` runs' public parts run Wasm under `wasi-proc-v3` with fuel and memory limits, no network, and no imports beyond the profile's. **In a separate process or worker, with its own storage, never in the process that holds the person's keys**, because of side channels between code in one process.
- **Draws weigh persons, not devices.** One ticket per person (the mark of Spec 13 §5). The person's own devices decide among themselves which device takes a seat, by tier and caps. **Two devices of one person never hold two seats of one group:** that would give one person two shares.
- **Pseudonymity: working shows when somebody is online.** A drawn executor answers or doesn't, at times everybody sees. So **executor work is done under a name used for nothing else**, as validators do (Spec 10 §5, PROOFS_BY_DESIGN.md §10.3). Names with a mark in place of the account are built for domains that want them, and [a table](PRIVATE_COMPUTE_PHASE2-4.md) (§5.7) says what each step shows. All names of one person in a domain have the same mark, so a new name doesn't end what was learnt about the old one. What still links:
  - the name's times against the person's other names: one right name out of 10,000 after 3 to 6 days at ten signs of life a day (PROOFS_BY_DESIGN.md §10.3, calculated there). What helps: a device that stays on, or fixed watches (say each evening while charging) kept for a season;
  - pay to the executor name, unless it is paid into hidden coins (§13);
  - the network address, unless through the relay;
  - the same device acting as executor name and as the person at the same moment, from one address.
- **Earning.** The ledger has no fees: its direction is load-adaptive limits per person and rewards that are cheap and only roughly fair. So:
  - **The commissioner pays for the work**, in whatever asset the task's escrow holds, per run class at a posted price. That is payment for a service between two parties, not a fee to the ledger;
  - **the ledger may add a rough reward for standing ready** (ledger Spec 28 §5.6, "a reward, if a group wants one"), by presence and tier, not per run;
  - **accounting stays cheap:** each executor folds its work into the hourly root it already posts (§9.4), and pay is settled once per executor per week. A spot check that finds a wrong result voids that period's pay and the bond. Nobody counts runs one by one on the log.
- **Risk is set by the colluding fraction, not the size of the pool.** A million executors help only if the share `f` of them who would collude stays small. At `f = 1%` a drawn 2-of-3 group can read with probability 3.0·10^-4 and an 11-of-21 group with 3.2·10^-17; at `f = 20%`, 10% and 9.7·10^-4 (§12.1). Wide participation is valuable because it may lower `f`: most people are honest and not organised. But an organised adversary can join just as widely. The proposed default group of 31 leaves about one in a thousand even at `f = 20%` of those awake.

---

## 7. Keyed: computing under a key nobody on the executor's side has

### 7.1 Whose key

- **`own`:** the asker's B12 key (HOMOMORPHIC.md §10). Nobody else can ever open anything. **The output waits for the asker to come online.**
- **`task`:** a key made for this task alone by the keyholders (threshold), its public key published. Inputs are encrypted to it. Executors compute on ciphertexts. **Only the outputs the task names** (a decision bit, an amount) are opened by `f + 1` keyholders, under the rules of HOMOMORPHIC.md §9.4 for what may come out. *Assumes:* at most `f` keyholders collude, or they read everything of the task. *Why a key for each task:* the asker could put a crafted ciphertext among the inputs and learn the key through an opening (HOMOMORPHIC.md §2.3). With a key of its own, that harms only the asker's own task. Threshold decryption needs noise flooding on the opened value: for BGV the budget allows it (§10.2), for TFHE's small parameters it does not (Noah's Ark, Zama [lit.]).

### 7.2 Which scheme and library

| | Fits | Numbers found | Licence | Deterministic evaluation |
|---|---|---|---|---|
| **BGV, ours (B12)** | linear algebra: dot products, scoring, sums | one `mul_plain` of `N = 4096` in about 1 ms natively **[est.]**; a ciphertext 106 KB, an extracted answer 53 KB | ours | yes: NTT over primes, integers only |
| **TFHE-rs** (Zama) | any logic, 8- to 64-bit integers | 64-bit add 21.7 ms, comparison 21.9 ms, select 8.5 ms, bootstrap 3.94 ms on 8×H100 (v1.7). CPU figures found are older: add 150 ms, mul 425 ms (v0.7) | BSD-3-Clause-Clear, **a Zama patent licence is needed for any commercial use** | no: 64-bit float FFT. Results decrypt alike, but ciphertexts are not bit-identical across machines |
| **OpenFHE** | BGV, BFV, CKKS, FHEW/TFHE, switching between CKKS and FHEW | a gate in about 23 ms on a CPU [lit.] | BSD-2-Clause | integer NTT paths yes; CKKS no. C++, its WebAssembly port unfinished |
| **Lattigo** | BGV, CKKS, multiparty | to measure | Apache-2.0 | integer paths yes |
| **Poulpy** | bit-level TFHE-like and RLWE | none found for a secure set | Apache-2.0 | yes, with its integer backend. Needs a nightly compiler, and has no vetted parameters for gates |

All are lattice schemes, so post-quantum. None needs a trusted setup.

**Determinism matters more here than anywhere.** A keyed run's inputs are ciphertexts, which are public. If evaluation is bit-exact, **anybody can re-run an executor's work and challenge it**, with no privacy lost (§8.2). So `keyed` results that money rests on must come from integer NTT evaluation. A float FFT path is for the asker's own use, checked by decryption alone.

**Chosen:** BGV of our own for linear work, and **for logic a small evaluator of our own on the same ring, with OpenFHE's parameters**, since no library fits as released: [HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md) §2 says why, and what that means for a review. TFHE-rs only if the owner accepts Zama's commercial licence.

### 7.3 A hybrid: cheap linear algebra, then logic

Most private programs are a large linear part (scores, sums, a portfolio's value) and a small logical part (above a threshold, the best of ten). So:

1. **BGV** does the linear part: cheap, no bootstrapping.
2. **The wanted coefficients are extracted as LWE samples** (§10.1 uses the same step) and **key-switched to a TFHE-style key**. This is known in the literature as scheme switching (Chimera, Pegasus; OpenFHE's CKKS↔FHEW) [lit.]. Its composition with our B12 is [ours].
3. **TFHE-style bootstrapping** does the logic on the few values that remain.

What a developer writes does not change: one program with secrets marked (§5.3). The compiler decides which part goes where. HEIR (Google, MLIR) is the compiler infrastructure to take this from [lit.].

**GPU executors:** TFHE and CKKS run on GPUs (the numbers above are from 8×H100). An executor declares its GPU; a run's `limits` say how much it may use. A GPU run is deterministic if its kernels are integer NTT; that has to be checked for each library.

### 7.4 What is affordable in private mode **[est.]**

| Standing task | Work per run | `keyed` | `split` (21) |
|---|---|---|---|
| "If my portfolio's value falls below X, sell Y" (20 positions, one comparison) | 20 products, 1 comparison | BGV + one comparison: 3 to 10 s on one core, once §7.3 joins the two | milliseconds of compute, about 8 round trips |
| "Score 10,000 new items against my profile, tell me the top 10" | 10,000 dot products of 512, a top-10 | 1,250 `mul_plain` ≈ 1.3 s; the top-10 in TFHE ≈ 10^4 comparisons ≈ minutes on a GPU node, and with what is built most of a day on one core | among three named seats well under 1 MB for each; in a drawn group of 31 about 20 MB for each (calculated) |
| "Match my needs against others' offers daily" (pairs of people) | one dot product per pair | §10: about 2 ms and 159 KB per pair | one multiplication per pair |
| "Summarise my mail daily with a language model" | thousands of tokens | some 33 s per token on 8 RTX 4090 (Llama-2-7B, partly encrypted, Jan 2026); a single-GPU claim of 1 token/s (Nyx, Dec 2026, not reviewed): **not affordable daily** | minutes per token: **not affordable** |
| "Ask an outside service" | — | impossible: the service sees the query | impossible |

**So model calls and outside services are `trusted`, named by the user.**

### 7.5 A decision made while the owner is offline

The task computes an encrypted decision and an encrypted action (amounts, recipient). Then:

- **`task` key:** the keyholders open only the outputs that the task names, once the run is accepted (§8). A program of the ledger acts on them within the task's power (§9.3). *Assumes* at most `f` keyholders collude.
- **`split`:** the group opens the named outputs to the ledger. *Assumes* at most `t` of the group collude.
- **`own` key:** nothing can act until the owner decrypts. A pre-signed order in the mandate that opens on the decision would need the decision opened, so it is one of the two above.

Either way the decision becomes public to the readers of the ledger where it acts. What stays private is everything that led to it.

---

## 8. Correctness: reputation, bonds, redo

### 8.1 Optimistic acceptance

- The executor claims `(request id, salted hash of the outcome, fuel, mode)` before a deadline, as a `$builders` claim extended to execution.
- **Accepted** when the challenge window ends. No entry is needed for acceptance.
- **Spot checks by peers, paid.** After the claim a coin decides, with a chance that the asker chose, whether other executors run it again. In phase 1 the coin comes from a secret of the asker and the claim ([phase 1](PRIVATE_COMPUTE_PHASE1.md) §5.3); for standing tasks from the presence seed of the second period after the claim, which programs can't read yet. Because the pick comes after the claim, an executor can't know which runs are checked.
- **Checkers are paid for every check** from what the asker paid, whether or not they find anything, and stake only what an honest one never loses. Claims and reports are hidden until all are fixed, so nobody is paid without running it (the verifier's dilemma [lit.]), and Truebit's forced errors aren't needed.
- **A checker of a `trusted` run reads the input.** So the asker says beforehand whether peers may, and how many, and is shown what that means. Without them only the asker's own device can look.
- **Bond** for each claim by itself. Cheating pays less than working if `(1 − s) · pay − s · bond < pay − cost`, where `s` is the chance of a check times the share of checkers who are honest and awake. At a pay of 100, a cost of 60 and 72 % such checkers that is a bond over 733 for a check of one run in ten, and over 4,067 for one in fifty (calculated).

### 8.2 What can be re-run, and by whom

| Mode | Checker needs | Who can check | Privacy lost by checking |
|---|---|---|---|
| `keyed`, deterministic evaluation | ciphertexts, evaluation keys, the circuit | **anybody** | none |
| `split` | shares | the group itself: checks inside the protocol (§6.5) | none |
| `trusted`, deterministic | plaintext | another server the user named, or the owner's device when online | the checker sees the data |
| `trusted`, not reproducible (model calls, outside services) | §8.4 | sampled repeats | the repeater sees the data |

A deterministic re-run that differs is **an objective fault**. The ledger's contract can't re-run it: `watch` re-executes one small batch step, not a WASI process. If a drawn peer differs from the claim, it goes by what enough of the market's judges recorded after running it. Then the bond is lost, a share to the challenger and the rest to the buyer (so challenging oneself doesn't pay), the executor gets a fault, and the run is redone by another. A proof of the run that the contract can check by itself could take the checkers' place later.

### 8.3 What reputation can and cannot protect

- **Can:** wrong results that a re-run shows; lateness, with a deadline and a penalty (new: `refundExpired` records a fault); an executor that walks away (the next one steps in, as `solvers` does).
- **Cannot:** **a privacy breach.** An executor who reads or sells data does nothing that anybody sees. Colluders in a split group, a trusted server that keeps a copy, a keyholder who keeps a share: none of it is ever on the log. The only defences are the modes themselves, fewer operators, and larger groups. A bond does not pay for a leak nobody can prove.
- **Partly:** non-reproducible work (§8.4), where a cheat that looks plausible may pass.

### 8.4 Work that can't be re-run

- **Open-weight model calls:** the executor commits to model digest, prompt, output, and a fingerprint of activations (TOPLOC [lit.]: robust to GPU nondeterminism, checked by re-running the prefill, about 100 times cheaper than generating). A spot check re-runs the prefill on the claimed output and compares fingerprints. So which model ran on which prompt can be checked, though no single output is reproducible.
- **Closed models and outside services:** the executor's word, with a receipt (request, response, time). Checks are sampled repeats by another executor, compared by meaning and not by bytes. Where a service signs its answers (ML-DSA), the receipt carries the signature. Classical TLS transcripts prove nothing under this project's rules: TLS-notary methods rest on classical key exchange and MPC with it.
- **What is left:** a plausible wrong answer may pass. Bonds and reputation make it costly over many runs, not impossible in one.

### 8.5 One contract in the ledger

`compute`, `compute_sla` and the agent's `Subtask` become one contract over run requests. `jobs` stays: it lists things to do outside, such as a bank payout, which nobody can run again. `Subtask` goes when the agent is rebuilt on powers.

- **`offer`** (executor: bond, price per fuel or per token, modes, domains);
- **`ask`** (the run or the task, escrow, `runs`);
- **`claim`** (with the deadline);
- **`challenge`** / **`verdict`** (the checkers' quorum of `results.ts`, who ran it again or, for non-reproducible work, sampled it);
- **`settle`**, later batched per executor and period (§9.4).

Its laws are those of `compute_sla` (proved in Lean), and one for a missed deadline. There is no arbitrator.

---

## 9. Standing tasks

### 9.1 The record

```text
task = { run: fn and inputs (sealed, §6.4), runs, trigger: { every: ms } | { when: row-condition },
         budget: { perRun, perPeriod }, may: power, until, executors: draw }
```

### 9.2 Firing without anybody online

Nothing fires by itself in Chronolog. So **firing is paid work**. A task names who runs it, and in `trusted` only those to whom its input was sealed can: the named executor, and after `grace` its standbys in their order. In `split` it is the group. Whoever missed a turn has a fault counted ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §4). A condition on a row is checked by the same entry: the firer shows the row (docs/SHOWN.md), and the program checks it.

### 9.3 Bounded authority

What a task may do is a power of the owner's account (the rights `total`, `period`, `to`, `untilMs`; powers once docs/POWERS.md lands): it may pay at most so much, to these, until then. An opened decision (§7.5) acts only through that power. A task cannot widen its own power.

### 9.4 The whole cost, driven to the minimum **[est.]**

Assumptions: ML-DSA-65 signature 3,309 B; an entry about 4 KB; a contract step about 1,000 to 2,000 fuel, as a plain payment (ledger `COSTS.md`: 1,026 fuel used).

| | on the log | every member replays | executor | checking |
|---|---|---|---|---|
| **A run that does nothing** (the usual case) | one 32-byte leaf in the executor's hourly root (one entry per executor per hour for all its tasks) | nothing per run; one entry per executor-hour | its compute and pay | `spot` × one re-run |
| **A run that acts** (pays, writes) | one entry, about 4 KB | one contract step, about 2,000 fuel | as above | as above, plus the challenge window before it counts |
| **Payment to executors** | one settlement per executor per day | one step | — | — |
| **A challenge** | 2 to 3 entries | a comparison of hashes | bond at stake | a re-run |

**Example, an hourly price watch in `split` (21):** a day has 24 leaves (768 B of roots, shared with all of the executor's tasks), no entry unless it acts, and 21 × a few milliseconds of compute per run. At `spot = 2%` it costs about half a re-run per day. **In `trusted`:** the same log cost, one executor.

**What was cut:** no entry to accept, none per run unless it acts, payment batched, results as content declared in the root and fetched only when challenged.

### 9.5 A replacement executor, while the owner is away

| Mode | How the replacement gets the input | Privacy cost |
|---|---|---|
| `keyed` | nothing to do: ciphertexts and evaluation keys are public | none |
| `split` | resharing by the rest of the group (§6.6) | one more group of `n` people who once held shares |
| `trusted` | (a) the owner pre-seals to `k` standby servers; (b) the input sits under a named label of the keyholders that re-boxes to whoever the task's contract assigns (HOMOMORPHIC.md §6.7); (c) the old server hands over, if alive | (a) `k` servers can read it; (b) `f + 1` colluding keyholders can; (c) none new |

Default for `trusted`: one standby (a), because the owner chose trusted servers anyway, and the keyholders (b) as a fallback that the owner opts into.

---

## 10. A program on it: private matching

Two parties, A with `a` and B with `b`, want `⟨a, b⟩` (or a set overlap as a dot product of indicators, or mutual interest as a product of two bits). Neither shows their vector.

### 10.1 The owner's claim, checked

*The claim:* A sends `Enc_A(a)` under A's own B12 key. B computes `mul_plain` by `b` reversed, masks every coefficient but the one with `⟨a, b⟩`, re-randomises with a fresh encryption of zero, and floods the noise. A decrypts one number. No keyholders are needed if both follow the protocol.

**It holds for an A who follows the protocol.** HOMOMORPHIC.md §13.7 says only that the *strict* design, which has no products, cannot do it. But it needs one correction to hold at all, and another to hold against a cheating A:

1. **The re-randomisation is not optional.** `c1·b_rev` alone gives `b` to whoever knows `c1`, which A does. Adding `Enc_pk(0)` with fresh `u'` makes `c1' = c1·b_rev + a_pk·u' + t·e1'` pseudorandom under RLWE. `a_pk` comes from a hash of `kid`, so A cannot choose it.
2. **The noise leaks `b` in every coefficient, not only the one wanted.** A knows its own encryption noise `v` exactly. It decrypts `m + t·(v·b_rev + …)` in all `N` coefficients, so it sees `v·b_rev` as `N` linear equations in `b`. Masks only hide values modulo `t`, not the noise. **Flooding all `N` coefficients to `λ = 40` does not fit B12** (`t·B = 2^108.2 > Q/2 = 2^102.9`).
3. **The fix: return one coefficient only.** B extracts coefficient `k = d − 1` as an LWE sample `(β, α)` (sample extraction) and floods that one value. No masks are needed. The answer is `(N + 1)` numbers at all four primes, **53 KB**. It is not switched down to two primes: B12's primes are 1 modulo 2^16 but not modulo 2^24, so the switch would also scale the message, a second rule for 26 KB. The exact rules are HOMOMORPHIC.md §10.4; built in `rust/he/src/matching.rs`.

### 10.2 The numbers over B12

`log2 Q = 103.88`; fresh noise bound `ν = 73,992`; flood `F` uniform in `[−B, B]` at coefficient `k`; `B = R − X`, the largest that still decrypts. `X` and `B` follow from the public shape (`d`, the number of items, the largest entry), never from what the items are. Here `λ = log2((2B + 1)/X)` is statistical privacy for an honest A (the distance of its view from one without B's noise is `X/(2B + 1)`), and the cap is `log2(Q/(2B + 1))`, what the numbers of one answer tell any A (`rust/he/src/bounds.rs`, checked against `private-compute/noise.py`):

| vectors | `t` | score below | `‖b‖_1` | noise `X` | largest `B` | `λ` (honest A) | cap per answer, any A |
|---|---|---|---|---|---|---|---|
| int4 (±7), d = 512 | 2^16 | 2^14.6 | 2^11.8 | 2^28.0 | 2^86.9 | **59.9** | 16 bits |
| int8 (±127), d = 512 | 2^24 | 2^23.0 | 2^16.0 | 2^32.2 | 2^78.9 | **47.7** | 24 bits |
| int8, d = 256 | 2^32 | 2^22.0 | 2^15.0 | 2^31.2 | 2^70.9 | 40.7 | 32 bits |
| int8, d = 512 | 2^32 | 2^23.0 | 2^16.0 | 2^32.2 | 2^70.9 | 39.7: **refused**, below 40 | |

*Corrected 1 January 2027:* an earlier table had 57.9, 45.7 and 37.7. Those kept a bit in hand and room for the switch to two primes, which is not done; `noise.py` still computes them that way.

**Costs:** A makes a key and encrypts (milliseconds), sends 106 KB (53 KB with a symmetric ciphertext, plus the 53 KB public key once per session). B does one `mul_plain`, one encryption of zero and one extraction, about 1 to 2 ms, and answers with 53 KB. One product serves every item of it that is asked for: each item asked is one answer, and counts as one.

### 10.3 A cheating A

- **Without extraction,** a crafted ciphertext (`c1 = 0`, `c0 = Q/256`) puts `Δ·b` in every coefficient, above a flood of `2^96.2`. **One query reads about 6.7 of the 8 bits of every entry of `b`.** This is the malicious-client amplification that MUSE measured against semi-honest secure inference [lit.].
- **With extraction and the largest flood, the answer has two parts, held for different reasons** [ours]:
  - **The numbers, `β`, without any assumption.** `β = c + t·F (mod Q)` with `F` uniform on `2B + 1` values, and `t` is invertible modulo the odd `Q`, so each value of `β` has probability `1/(2B + 1)` or 0, whatever `b`, the query or earlier answers. Guessing anything about `b` after `r` answers succeeds at most `(Q/(2B + 1))^r` times as often as before: `log2 t` bits an answer to within `10^−4` (table above). This is stronger to act on than mutual information and holds for an A who chooses each query by the answers before.
  - **The vector, `α`, only under RLWE.** It is extracted from `c1·b + â·u' + t·e1'`, with `â` from the hash of `kid` and `u'`, `e1'` fresh from B's coins, whatever public key A sent. If RLWE with these parameters were broken, `α` would tell more.
  - **A malformed query gains nothing over an honest query with a freely chosen `a`**, which gives `log2 t` bits anyway, for example `a = (1, 2^8, 2^16)` packs three int8 entries of `b` into one score.
- **That is a bound on information, not simulation security.** A can learn a linear form of `b` at a scale no honest `a` gives, still at most 24 bits. Range proofs on `a` would not help much: the honest score alone has about 24 bits.
- **So what limits A is how many answers B gives, and the bits add up over all of them.** B's vector (int8, d = 512) has 4,096 bits: about 171 answers of 24 bits read it all. **B answers at most `cap` items per asker and `all` items to all askers in a period**, counted in the log by the program `match` **before** any of them goes out, and answered only once that count is final (HOMOMORPHIC.md §10.5). *Corrected 2 January 2027:* this said that answers were counted by the person mark of Spec 13 in B's own row. A batch program sees the signing device, not the person, so somebody with `k` devices gets `k·cap`; `all` is the bound for everybody together, and over many periods the bits still add up. A count on B's own device alone would not hold either when B has two devices, or gives an answer again after a crash with fresh coins, which shows the difference of two floods: the coins now follow from the ask.
- **Coarser answers:** (a) B adds discrete Gaussian noise to the score slot before extraction. It is B's noise protecting B's data, so no trust is needed. Example: `σ = 3.65·10^5` is 0.044 in cosine units, and is zCDP `ρ = 0.5` per query against a change of one coordinate. (b) A threshold bit needs a comparison, which takes `split` or TFHE. (c) A bucket of the score, the same.
- **Proving well-formedness** (cut-and-choose with rejection sampling, or a lattice proof) fits B12 only for int4: it needs `2^98.6` against `2^102.9`, and `2^110.7` for int8. It is not needed once extraction caps the leak.

### 10.4 A cheating B

- **B learns nothing of `a`** whatever it does (IND-CPA of B12). It learns only sizes and timing.
- **B can return any value:** any linear function of `a`, or garbage. A cannot tell. If A *acts* on the result (reveals contact details above a threshold), B learns one bit of a function it chose per query (HOMOMORPHIC.md §10.3).
- **If A ever sends a decrypted value back to B, B can learn A's key:** the answer `(0, X^j)` decrypts to `s_j` and passes the noise check. **One key per query when anything computed from the decryption goes back.** Keys cost milliseconds.
- **Correctness against B** needs `b` committed and the product checked: by `split`, or by keyholders.

The sessions that carry this between two devices of a log, and the table of what each side, the operator and readers of the log learn, are HOMOMORPHIC.md §10.5.

### 10.5 Both learning, and stronger variants

- **Mutual learning:** A learns the score, B learns nothing. Running it both ways lets each use a different vector. Fairness between two parties is impossible in general (Cleve 1986 [lit.]). **For both to learn the same correct score, run it in `split`:** a dot product costs one multiplication in replicated sharing [lit.], and the group opens it to both at once.
- **Set overlap:** indicators hashed into 4,096 bins for small sets, with collisions as error. For larger sets, a dedicated post-quantum PSI: Liu–Rosulek–Trieu 2026 with ML-KEM, 0.25 ms and 1.67 KiB per item [lit.]. Not built here.
- **Mutual interest:** a `d = 1` product. Pretending interest to learn the other's bit is inherent in the function; only a signed, committed "like" that opens when mutual deters it.

| Variant | A cheating | B cheating | Cost per match |
|---|---|---|---|
| keyed, two parties, extraction | ≤ 24 bits per answer by the numbers, the rest under RLWE; a cap per asking device, and one for all askers | wrong result; 1 bit per A's reaction | 159 KB, ~2 ms, one round trip, no third party |
| keyed + B's DP noise | ≤ 24 bits, noisy | same | same |
| split (21) | only the score, of range-checked inputs | only the score; correct | one multiplication, ~10 round trips with checks, 21 executors |
| keyholders with abort (§6.6) | same | same | Prio3 contributions (~66 KB each for d = 512), 5 steps of the `he` domain |

---

## 11. Leakage traded for speed: modifiers named in `leak`

Each is an entry in `runs.leak`, shown by the device before sealing, and counted against a budget per person where it is differential privacy.

| Modifier | What is revealed, exactly | If the assumption fails | Saves **[est.]** | Literature |
|---|---|---|---|---|
| `bucket(k)` | which of `k` clusters, `log2 k` bits per query, to the executor | — (no assumption: the leak is the price) | work ÷ `k` | Apple's PNNS reveals a shard under DP ε = 0.8, δ = 10^-6 via an OHTTP relay; Tiptoe hides it and pays with 56.9 MiB per query [lit.] |
| `bucket(k, dp ε)` | the cluster, randomised, plus fake queries | — | work ÷ `k`, plus fakes | Wally: 7 to 28 times Tiptoe's throughput [lit.] |
| `sketch(m)` | an `m`-bit SimHash or MinHash | — but the leak is larger than it looks: preimages and reconstruction of 10% of histories were shown for FLoC and MinHash hierarchies; MinHash of a small universe gives its members away | pre-filters pairs before a private product | Turati et al., PoPETs 2023 [lit.] |
| `dp(ε, δ)` on outputs | a noised output; each query spends the budget | — | fewer checks on differencing | McGregor et al.: two parties without cryptography can't get an inner product better than `Ω(√n)` error [lit.]; with a private product the noise is `O(1/ε)` |
| `hardware` (TEE) | plaintext to the chip vendor's trust chain | the vendor's keys, or anybody with physical access: TEE.fail (Oct 2025) took TDX's ECDSA attestation keys with a bus interposer under $1,000 [lit.] | native speed, any program | **conflicts with "post-quantum, no trusted setup"**: attestation is ECDSA, rooted in a vendor. The owner's call; not recommended |

`abort` and non-colluding helpers are not modifiers here: they are how `split` works (§6).

---

## 12. Levers against being targeted

Nothing defends a user against collusion of a large part of the whole pool. What a user can do is make themselves a poor target: hard to recognise, hard to steer toward, and costly to read. Each lever is a field of `runs.levers` (or `runs.anon`), is shown by the device before sealing, and is bound into the request's id like the mode.

### 12.1 Threshold and group size

The chance that a drawn group holds at least `k` colluders out of `n`, for a colluding share `f` of the pool (calculated by `risk` of `rust/private/draw`, whose tests compare each number here):

| `k`-of-`n` | `f = 0.05` | `f = 0.1` | `f = 0.2` | `f = 0.3` | protocol | liveness |
|---|---|---|---|---|---|---|
| 2-of-3 | 7.3·10^-3 | 2.8·10^-2 | 1.0·10^-1 | 2.2·10^-1 | replicated 3PC, honest majority (§5.1) | all 3 compute |
| 3-of-5 | 1.2·10^-3 | 8.6·10^-3 | 5.8·10^-2 | 1.6·10^-1 | Shamir, honest majority | all 5 compute, any 3 keep |
| 4-of-7 | 1.9·10^-4 | 2.7·10^-3 | 3.3·10^-2 | 1.3·10^-1 | Shamir, honest majority | all 7 compute, any 4 keep |
| 11-of-21 | 1.1·10^-9 | 1.4·10^-6 | 9.7·10^-4 | 2.6·10^-2 | Shamir, honest majority (ATLAS) | all 21 compute, any 11 keep |
| 16-of-31 | 2.2·10^-13 | 6.9·10^-9 | 8.8·10^-5 | 9.5·10^-3 | same | all 31 compute, any 16 keep |
| 3-of-3 | 1.3·10^-4 | 1.0·10^-3 | 8.0·10^-3 | 2.7·10^-2 | **dishonest majority** (SPDZ family) | all 3 |
| 5-of-5 | 3.1·10^-7 | 1.0·10^-5 | 3.2·10^-4 | 2.4·10^-3 | dishonest majority | all 5 |

- **`k < n/2 + 1`** gives the cheap honest-majority protocols of §5.1.
- **`k = n`** needs a *dishonest-majority* protocol: SPDZ and its successors, with multiplication triples made beforehand by OT (MASCOT, SPDZ2k) or by lattice encryption (Overdrive/LowGear). These are post-quantum when their base OTs are, or when they use LWE. MP-SPDZ has them. **Cost:** making triples dominates, one to two orders of magnitude more traffic and time than honest majority [lit.; to measure on our hardware]. Every seat must be online, and any one can stop a run.
- **Default (proposed):** 14-of-31 with 27 computing (`c = 13`, `d = 4`), also for long-lived secrets that are computed on. 16-of-31 (`c = 15`) needs all 31 online to compute, so it fits only what merely rests. 2-of-3 only among three servers the user names. The user configures it (§12.7).

### 12.2 A seat of one's own

The user names a seat whose share is *needed*: their own home box, their own laptop, or a server they trust not to collude. Then no drawn group can read, however large `f` is, unless that seat is compromised too.

- **Protocol:** the own seat is one party in a dishonest-majority computation, beside the drawn group (`k = n` over the own seat plus the group), or the simpler two-party form with one executor. Cost as `k = n` above.
- **When it is offline, the run waits.** A standing task with an own seat needs an always-on machine of the user's. A user may opt for a fallback ("after 24 hours without my seat, run with the group alone"). That is written in the request, and the device shows it as a weakening the user chose.
- **Residual risk:** the own machine itself, and for a trusted third party, that party.

### 12.3 Diversity and exclusions

- **Per provider and region:** at most `⌊(k − 1)/2⌋` seats of any declared provider (§6.3). Costs a smaller pool.
- **Exclusions:** the user may exclude named executors or providers. **A unique list of exclusions is a fingerprint:** it links all tasks of that user, and the draw must be checkable, so the list is public. So the kit offers a few standard diversity presets, and personal exclusions come with a warning that they link.

### 12.4 How long a group is kept

**The tension:** each redraw is a new lottery for the same secret, `1 − (1 − p)^K` after `K` draws. A kept group gives colluders inside it time to find each other.

| group, `f = 0.2` | one draw | weekly for a year (52) | hourly for a month (720) | hourly for a year (8,760) |
|---|---|---|---|---|
| 2-of-3 | 0.10 | 0.997 | 1 | 1 |
| 11-of-21 | 9.7·10^-4 | 4.9·10^-2 | 0.50 | 1 |
| 16-of-31 | 8.8·10^-5 | 4.6·10^-3 | 6.2·10^-2 | 0.54 |

**Finding each other is no obstacle within a group:** its members talk to each other for the protocol anyway. What a kept group costs is time for bribery, which no lever can see. A signed offer to collude is evidence that a member can post, and it is sanctioned. That is weak.

**Policy (recommended):**

1. **A long-lived secret keeps one group for its life**, up to a year.
2. **Failed seats are replaced one by one.** Each replacement is a small lottery: about 4·10^-4 added per seat for 11-of-21 at `f = 0.2`, against 9.7·10^-4 for a whole new group. So at most `n/2` replacements a year before the user is asked.
3. **Shares are refreshed within the group each epoch** (proactive, §6.6). Colluders then have to gather `k` within one epoch, and old shares are useless if erased. Erasure can't be checked.
4. **Data that is new each run** (the hour's prices, a new document) is a new secret. Its own short group per run costs one lottery for that data alone.
5. **Redos** (§6.5) replace the disputed pair, not the whole group.
6. **14-of-31 also for secrets kept a year,** with resharing: 16-of-31 could compute only when all 31 are there.

### 12.5 Traffic and padding

- **Sizes** padded to powers of two (inputs, outputs, content). Costs up to twice the bytes.
- **Times:** standing tasks fire on a common grid (on the hour) and fetch results at random times within the hour. Free.
- **Cover traffic:** dummy tasks in the same class as real ones. Costs their price, and is worth it only where a task's mere existence would identify the user.

### 12.6 What nothing defends against

- **Global collusion:** if a large share of the pool colludes (`f = 0.3`: an 11-of-21 group reads 2.6% of the time), every drawn group is suspect. Only an own seat (§12.2) or `keyed` mode helps then.
- **The data itself:** a program that reads your mail learns who you are, in whatever mode it runs, once any output is opened.
- **What the task does in the open**, such as paying a known party.
- **A compromised own machine,** and a trusted server the user named.
- **A provider that hosts many seats** under false declarations, and side channels on the executors' hosts.
- **Share markets after the fact:** old shares sold later, if erasure was a lie.

### 12.7 Collusion tolerance, configured

A run says how much it withstands, and the system works out the rest:

```text
levers.withstand = { colluders: c, dropouts: d }        domain default and minimum in the domain's config
```

| Asked | Derived | Protocol | Price |
|---|---|---|---|
| `c = 1`, `d = 0` | 3 seats, replicated | 3PC, honest majority (§5.1) | cheapest |
| `c`, `d`, group may be large | `k = c + 1` to read; **`2c + 1` must be online to compute**; `n = 2c + 1 + d` | Shamir, honest majority (ATLAS-style), abort | linear in `n` per multiplication |
| `c ≥ n/2` (a small group, or an own seat that must count) | `n = c + 1`, `d = 0`: all online | **dishonest majority** (SPDZ family, §12.1) | one to two orders of magnitude more traffic and time [lit.; to measure]; any seat can stall the run |

- **Dropout tolerance raises the read risk** unless `c` rises with it. More seats are drawn at the same threshold: 11-of-21 reads with probability 9.7·10^-4 at `f = 0.2`, 11-of-25 with 5.6·10^-3 (calculated). So **the proposed default raises both: `c = 13`, `d = 4`**, 31 seats (§6.1). When more than `d` are away the run pauses, seats are replaced by resharing from any `k` holders (§6.6), and the run resumes.
- **A domain may set minimums** (`c ≥ 5`, say) for runs on its data, enforced by the program or contract that takes asks. Or it offers one tolerance or a few and takes no other, so that nobody stands out by theirs (§12.8).
- **Named in what is signed, never lowered:** `withstand` is part of `runs` (§3.2). A redo, a replacement or a resharing that would leave fewer than `c + 1` needed to read, or fewer than `d` spare, is refused. The run waits or fails, and never goes on weaker.
- **Before signing, the app shows** the derived shape, its price class and expected latency, who must be online, and the chance that a drawn group can read at `f` = 1%, 5% and 20%.

### 12.8 Who learns the tolerance, and how to say nothing by it

**The tolerance of a run can't be hidden from somebody who is serious. What can be hidden is how much you wanted.** A domain offers one tolerance, everybody there takes it, and then it marks nobody. Built, for drawn groups.

**Who learns it, if each person asks for their own:**

| Who | Learns it from | Can it be denied? |
|---|---|---|
| **Whoever reads the log** | the request; how many are drawn; the size of the dealing, which has full shares for `n − c` seats; who computes, once a try fails; how many give the same word before it is settled, and how many hashes stand in it | **Only on paper.** See below |
| **Each seat that computes** | the degree of its own shares, and the `2c` others it exchanges messages with | **No.** It can't compute without knowing who else does. To let more send than are needed, so that none could tell, gives a liar two answers to compare, and that is how four protocols were broken ([phases 2 to 4, §2.4](PRIVATE_COMPUTE_PHASE2-4.md)) |
| **Each seat that stands by** | its box in the dealing, whose size and place depend on `c`, and the log | as for whoever reads the log |
| **The domain's signers** | they run the program, which has to know it: to refuse what is below the minimum, to keep a provider from too many seats, to reckon the risk, and to know how many voices settle something. And they see who sends what when | No |
| **Who watches the traffic**, or carries it | `2c + 1` devices that all begin to talk to each other, for how many rounds, and when it ends | Only with a steady stream of dummy traffic from everybody who stands. Names and the relay hide *who* they are and not *how many* |

**Why a commitment in place of the number was not built.** The request could carry a salted hash of its tolerance, and all groups could have 31 seats. It would look hidden and wouldn't be:

- **One dishonest seat is enough to tell,** nobody would know who did, and nobody can be punished for it. In a group of 31 there is at least one with a chance of 27% if 1% of the pool are dishonest, 80% at 5%, and 99.9% at 20% **(calculated)**. Somebody who wants to target people would keep a few seats for that alone.
- **It would weaken what protects the run.** The program could hold it only to the lowest tolerance that is allowed: the limit for a provider, the voices that settle something, and the risk that it lets through would all be those of the weakest group.
- A proof that the hidden number is above the minimum gives the log nothing of this back, and the seats would still know.

**What is built: everybody has the same.** The config of the program `groups` ends with `offers`, up to four of `[c, d, redos]`.

- **The program takes no other drawn group there** (`offer`), and no named seats. The number of tries belongs to it, since it stands in the request too and makes the dealing larger.
- **The device takes the first offer that is enough** (`askingFor` of `@chronolog/derivations/split`). Two people whose wishes no offer tells apart ask for the same, to the byte but for keys and ids. So the shape, the sizes, the number of those who compute and the number of messages for the same circuit say the same of both, **to the log's readers, the signers, the seats and whoever watches the line alike.** Nothing has to be believed of anybody for that.
- **All that you insist on is settled before you ask.** A request that is refused stands in the log with your wish in it. And whoever asks, sees which group was drawn and then doesn't deal to it, shows that its risk was too much for them, since everybody can work that risk out. So the domain's own highest risk (`risk5`) is compared with yours first, and the domain draws no group above it, reckoned at 5% dishonest. Whoever wants to be sure at 20% has to settle that by the offer and the size of the pool, and before asking too. If the domain doesn't promise enough, `askingFor` gives null and nobody hears that you looked.

**What you should know before you choose:**

- **The attacker still knows how many seats they need:** `c + 1`, which is 14 for 31/13/4. They don't learn from it whom it is worth it for. What makes that number hard to reach is its size and that names aren't people ([§5.7 there](PRIVATE_COMPUTE_PHASE2-4.md)), not that it is secret.
- **More than one offer is a mark again.** Whoever takes the higher one says that the lower wasn't enough. Offer a second only if many will take it. **One offer, 31/13/4, is the proposal.** A domain that few use marks its users as well, and so does going to another domain because it offers more.
- **Somebody who wanted less pays for the rest.** 27 devices compute where 11 would do for `c = 5`. In a large circuit each of them sends about the same as in a small group, so the whole costs rather more than twice as much. In a small circuit the checks weigh more, and these grow for each device with the number of the others. The dealing has 18 full shares of each word in place of 6.
- **More tolerance isn't always less risk.** Spare seats are seats too. Who wants `c = 12`, `d = 0` and gets 31/13/4 has a group that can read with a chance of 7.2·10^-11 in place of 3.6·10^-11 at 5% dishonest, and 1.3·10^-3 in place of 3.7·10^-4 at 20% **(calculated)**. So look at the risk of the offer and not at the two numbers.
- **These still tell people apart:** the program, the sizes of inputs and outputs, `short` or `steady`, `now` or `next`, whether a group is kept, when you ask, and how often. Choose `steady` because a run is long, and not because you are careful.
- **Where a domain has no offers,** or for three named seats, everybody reads what you chose. Three named seats say in the open that one liar is enough for you.

**What could go further,** and isn't built: **virtual parties**, where each visible seat is a small group of its own and a seat sees only that and the outer shape, at 10 to 100 times the cost **[est.]**; and a second group that masks the input, of which the first doesn't know, which works for linear functions alone. Sharing that hides who can read (Sehrawat–Yeo–Desmedt 2021, from LWE) keeps a secret and doesn't compute on it. Each would hide the true number from seats, and none of it from a large ring. With one offer there is little left for them to hide.

**Shown by:** Lean over the Rust (`offer_is_enough`, `wish_hidden`, `nothing_else` in `rust/private/runs/proof`); `specs/tla/HiddenTolerance.tla`, where two people with different wishes stay alike in all that is seen, with five rules each left out once; the program's tests; and `packages/verify/src/groups-program-offers.test.ts`, where three people ask and deal in a log and what it has of them is compared. That equal shapes give equal traffic rests on the engine, whose messages follow from the circuit and the group alone.

---

## 13. Anonymity of the commissioner

Who commissions a run should not be recognisable to executors, to the ledger's members and readers, or to network observers, so that nobody can target a particular patron with selective failure, cheating, or attention. **Built, not reviewed from outside:** asking with a key for one use and a proof of being in the log, eight times a day, where nobody is paid ([phases 2 to 4, §5.7](PRIVATE_COMPUTE_PHASE2-4.md)). The rest builds on designs that are **not built and not reviewed**: hidden coins (ledger Spec 13 §3–4, Spec 28 §6), names (Spec 28 §7, PROOFS_BY_DESIGN.md §10 and §10.6), and the relay.

### 13.1 From funding to refund

| Step | How | What it shows |
|---|---|---|
| **Funding** | the escrow is paid from a purse of hidden coins to the compute contract (Spec 13 §4: "to a contract by name the payer opens the values"). **Prices come in a few fixed classes**, so an amount says only the class | that somebody paid one class's price, when |
| **Posting** | the ask is signed by the purse's one-use key, in the same entry as the payment. No account signs, and no name. It goes through the relay | the program's hash, the mode, sizes (padded), the time |
| **Rate limit without identity** | the purse's pass "day, `j`" (Spec 13 §4) bounds how many asks a person makes a day, and a mark for making ready (Spec 28 §6.4) bounds purses. Both without saying whose | nothing |
| **Executor selection** | the draw of §6.2, from the seed after the ask is final. Executors can't choose asks or patrons | — |
| **Aimed cheating** | executors see only the ask: no identity, inputs sealed. They can aim at a program hash or a size. So popular programs and padded sizes are the patron's cover | — |
| **Result** | sealed to a one-use ML-KEM key in the ask, declared as content in the claim, fetched through the relay at a random time | that the result was fetched |
| **Refund** | to a sealed name `back` given in the ask (the purse's `back` pattern): the contract pays into hidden coins | nothing of whom |
| **Dispute** | the one-use key signs the challenge, and the challenge bond comes from another purse. For `keyed` and `split` anybody can check. For `trusted`, the patron reveals inputs to the checker alone | that this ask was disputed |

### 13.2 Standing tasks

- **All runs of one task link to each other** through the task's record. That can't be avoided, since the task is one thing. They need not link to the person.
- **Top-ups** come from fresh purses at random times, never right after a payment of the person (Spec 13 §4: "time is the real leak").
- **Separate tasks** use separate keys and separate purses.
- **Actions that pay known parties** identify the task's owner to whoever knows both. Pay to sealed names where possible.

### 13.3 Metadata

| Leak | What helps | Cost |
|---|---|---|
| Timing of asks, fetches, top-ups | common grid, random fetch times, purses made at random times | latency |
| Amounts | fixed price classes | overpaying up to the next class |
| Program hash | popular programs, the kit's shared ones. A program used only by one patron names them. A program sealed as a private input of a public interpreter hides it, at the cost of running the interpreter privately (`split` or `keyed`, far slower) | — |
| Sizes | padding to powers of two | up to ×2 bytes |
| Network address | the relay ([`@chronolog/relay`](../packages/relay/README.md)), run by somebody else (PROOFS_BY_DESIGN.md §10.3) | the relay's trust: it must not compare notes with the ledger's readers or the desk |

### 13.4 How large the crowd is

The crowd of a patron is those who ask for runs of the same class and program in the same period, not all members. **Early on it is tiny:** in a ledger of a few hundred people, the users of one program in a week may be a handful. So the device shows an estimate (distinct purses that funded that class and program in the last week, rounded down as PROOFS_BY_DESIGN.md §10.4 does) and warns below 1,000. **Below 100 it doesn't call the ask anonymous.** Those figures are that document's judgement, kept here.

### 13.5 Measured costs

From the trial circuit of PROOFS_BY_DESIGN.md §10.6 (ledger Spec 13 §4), on a busy core, honest proofs only: **making a purse ready 2.0 s and 363 KB (128 steps), 8.0 s and 383 KB (512 steps), checked in 13 to 17 ms.** A name's proof: 170 ms in Chromium, 0.34 MB, checked in 8 ms. Combining proofs is off (Spec 28 §6.3). A payment from a purse is about 7 KB. No phone was measured.

**So an anonymous one-shot ask costs about 2 s on the device, about 370 KB checked once by a drawn group, and a 7 KB entry.** A standing task pays it once per top-up, not per run.

### 13.6 What still identifies a patron

- **The data**, to a trusted server: it reads it. In private modes, whatever outputs are opened.
- **What the task does in the open.**
- **A program nobody else uses;** a size or time pattern nobody else has.
- **The desk** that sold the coins, with a shop, by amounts and times (Spec 13 §4 gives 93 in 100 for rare amounts, 4 in 100 for common ones after a day).
- **The relay** comparing notes with readers or executors.
- **A small crowd** (§13.4).
- **The person's lasting secret** in the hands of a thief or of somebody who forces them: all coins and names, for ever.
- **Executor work and asks from one device** at the same moments and the same address.

### 13.7 What this moves up

Anonymous commissioning needs the `hidden` contract. Its list before any ledger offers it (Spec 28 §6.6, steps 1 to 7, with the outside review) becomes a dependency of phase 3 of §15, not something for later. **The relay** moves to phase 1: it costs little, and every mode needs it against network observers. **One-use keys in asks, and refunds to sealed names,** come with the hidden coins in phase 3: without these the payment beside them names the payer.

---

## 14. What is proven, and what is ours

**In the literature:** noise flooding gives circuit privacy against an honest key owner (Gentry's thesis; smudging). It does not handle malformed keys or ciphertexts: that needs OPP14, Döttling–Dujmovic 2022, or sanitisation by bootstrapping (Ducas–Stehlé 2016). Also proven: replicated and Shamir honest-majority MPC with abort and its costs (Araki 2016, Lindell–Nof 2017, Chida 2018, ATLAS 2021, Abspoel 2020); pseudorandom secret sharing and share conversion (Cramer–Damgård–Ishai 2005); dynamic proactive sharing (CHURP 2019; Benhamouda et al. 2020); covert security with public verifiability (Asharov–Orlandi 2012); Cleve's impossibility of fairness; the two-party DP bound; the attacks on LSH; MUSE's amplification; TOPLOC; CT-Wasm's type system.

**Ours, to review:**

- the single-coefficient extraction with the largest flood, and its bound of `log2(Q / (2B + 1))` bits per query against any A (§10.3);
- RSS multiplication with abort on the keyholders' subsets (§6.6);
- the statistical check of Shamir dealings and its use of the ceremony's boxes (§6.4);
- the run request, the sealing of its work, result and output under one key, and `runs` with its floors and claims (§3.2, [phase 1](PRIVATE_COMPUTE_PHASE1.md) §3);
- the Wasm-to-circuit compiler (§5.3);
- scheme switching from B12 to a TFHE-style key (§7.3);
- task keys opened only for named outputs (§7.1);
- the cost model of §9.4;
- executing by default with tiers, and names used only for work (§6.7);
- the derivation of shapes from `withstand`, and the group-keeping policy (§12.4, §12.7);
- that equal shapes say nothing of what their askers wanted (§12.8);
- the anonymous ask with a purse key, price classes and sealed-name refunds (§13).

---

## 15. Build order: a usable general system earliest

| Phase | What | Usable for |
|---|---|---|
| **1** ([plan](PRIVATE_COMPUTE_PHASE1.md)) | run requests with `runs`; claims naming the mode; inputs sealed to one executor (§6.4); `chronolog serve --executor`; `--on <server>`; `$builders` execution claims with deadline, challenge by re-run and spot checks; the ledger's one compute contract with bonds and no arbitrator; **the relay** (§13.7) | **trusted** runs of any program, checked and paid |
| **2** ([plan](PRIVATE_COMPUTE_PHASE2-4.md)) | standing tasks: firing as paid work, hourly roots, batched pay, powers; standbys for trusted inputs; receipts and TOPLOC for model calls | the owner's ongoing tasks, in `trusted` |
| **3** ([plan](PRIVATE_COMPUTE_PHASE2-4.md)) | `split` with three named executors on our own engine; abort and redo; one-use keys in asks and refunds to sealed names (§13); **the `hidden` contract through Spec 28 §6.6** for anonymous funding | private general work among trusted-not-to-collude operators; anonymous asks |
| **4** ([plan](PRIVATE_COMPUTE_PHASE2-4.md)) | drawn groups of 31 (Shamir over a Galois ring, with abort), one place per person, domains, resharing for long-lived secrets, dispute control; `withstand` with domain defaults and minimums (§12.7); **executing on by default** on every admitted person's devices, with tiers, caps and names used for nothing else (§6.7); group keeping and seat replacement (§12.4) | **private by default** (`split`) without naming anybody, with wide participation |
| **5** | `keyed` on B12: matching and scoring with extraction, flooding and rate limits (§10); task keys opened by keyholders | private linear work with no group |
| **6** | the `chronolog-secret` crate, the CT-Wasm-style checker, the Wasm-to-circuit compiler | one source for every mode |
| **7** | `keyed` logic: the circuits of phase 6 on encrypted bits (**written**, HOMOMORPHIC_LOGIC.md); then a run request for it, several cores, the BGV-to-LWE hybrid, GPU executors | private logic with no group |
| **8** | one tolerance for all in a domain, so that it marks nobody (§12.8, **built**; a commitment would have hidden nothing); own seats with dishonest-majority protocols (§12.2) | being a poor target |

`strict` continues as HOMOMORPHIC.md §17 plans, in parallel. A review of §14's list comes before any phase carries value.

---

## 16. Decisions that are the owner's

1. **The size and threshold of drawn groups** (31 with `t = 13` proposed), and the assumed share `p` of dishonest executors. It is the same question as Spec 10's `L`, for executors.
2. **Whether a trusted server may be the default for model calls** once the user has named one, or must be named for each task.
3. **TFHE-rs's commercial patent licence**, against the small evaluator of our own that is there now (HOMOMORPHIC_LOGIC.md §2), which is several times slower and needs a review.
4. **Trusted hardware**: excluded, or allowed as `hardware`, with ECDSA attestation and a vendor root.
5. **Whether keyholders also act as a `split` group** (§6.6), or executors are a separate population.
6. **The fallback for trusted inputs** while the owner is away: a standby, the keyholders' label, or both.
7. **Rate limits for matching answers**, per person and period, as a default for the kit.
8. **Whether a task key held by keyholders** (§7.1) is acceptable for private decisions while the owner is offline, or only `split` may do that.
9. **Default collusion tolerance and domain minimums** (`c = 13`, `d = 4` proposed), and whether dropout tolerance may trade risk.
10. **Executing on by default**: tier limits, default caps (charging, unmetered, 25% of a core), and whether phones may hold seats in `split` runs at all.
11. **Who pays executors:** commissioners per run class, plus a rough reward for standing ready from the ledger or not.
12. **Who runs the relay**, which anonymity of commissioners and of executor names rests on.
13. **Which tolerance a domain offers to all** (31/13/4 alone is proposed, §12.8), and whether any domain gets a second. With one for all, virtual parties have little left to hide.

---

## 17. Sources

- Ostrovsky, Paskin-Cherniavsky, Paskin-Cherniavsky, *Maliciously circuit-private FHE*, CRYPTO 2014: <https://eprint.iacr.org/2013/307>. Döttling, Dujmovic 2022: <https://eprint.iacr.org/2022/495>. Ducas, Stehlé, *Sanitization of FHE ciphertexts*, EUROCRYPT 2016: <https://eprint.iacr.org/2016/164>.
- Lehmkuhl et al., *Muse*, USENIX Security 2021: <https://eprint.iacr.org/2021/1040>.
- Henzinger et al., *Tiptoe*, SOSP 2023: <https://eprint.iacr.org/2023/1438>. Asi et al., *Wally*: <https://arxiv.org/abs/2406.06761>. Apple, *Combining ML and HE*: <https://machinelearning.apple.com/research/homomorphic-encryption>. Servan-Schreiber, Langowski, Devadas, S&P 2022: <https://eprint.iacr.org/2021/1157>.
- Cramer, Damgård, Ishai, TCC 2005: <https://www.iacr.org/archive/tcc2005/3378_342/3378_342.pdf>. Lindell, Nof, CCS 2017: <https://acmccs.github.io/papers/p259-lindellA.pdf>. Chida et al.: <https://eprint.iacr.org/2018/570>. Abspoel et al., ASIACRYPT 2020: <https://www.iacr.org/archive/asiacrypt2020/12491421/12491421.pdf>. Goyal et al., *ATLAS*, CRYPTO 2021: <https://eprint.iacr.org/2021/833>.
- MP-SPDZ: <https://github.com/data61/MP-SPDZ>. CirC: <https://eprint.iacr.org/2020/1586>. HEIR: <https://arxiv.org/abs/2508.11095>. Watt et al., *CT-Wasm*, POPL 2019: <https://arxiv.org/abs/1808.01348>.
- Maram et al., *CHURP*, CCS 2019: <https://eprint.iacr.org/2019/017>. Benhamouda et al., *Can a public blockchain keep a secret?*, TCC 2020: <https://eprint.iacr.org/2020/464>.
- Asharov, Orlandi, ASIACRYPT 2012: <https://www.iacr.org/archive/asiacrypt2012/76580674/76580674.pdf>. Teutsch, Reitwiessner, *Truebit*: <https://people.cs.uchicago.edu/teutsch/papers/truebit.pdf>.
- McGregor et al., *The limits of two-party differential privacy*: <https://eccc.weizmann.ac.il/report/2011/106/download>. Turati et al., PoPETs 2023: <https://www.petsymposium.org/popets/2023/popets-2023-0101.php>.
- Liu, Rosulek, Trieu, *PQ PSI for small sets*: <https://eprint.iacr.org/2026/1985>. Chen, Huang, Laine, Rindal, CCS 2018: <https://eprint.iacr.org/2018/787>.
- Ong et al., *TOPLOC*, ICML 2025: <https://arxiv.org/abs/2501.16007>.
- PUMA: <https://arxiv.org/abs/2307.12533>. Mosformer: <https://eprint.iacr.org/2025/1510>. Encrypted Llama-2-7B (Jan 2026): <https://arxiv.org/abs/2601.18511>. Nyx (Dec 2026, preprint): <https://alphaxiv.org/abs/2612.41522v1>.
- TFHE-rs benchmarks and licence: <https://docs.zama.org/tfhe-rs/get-started/benchmarks>, <https://www.zama.org/post/1000-tps-confidential-transfers-gpu-zama-protocol>, <https://docs.rs/crate/tfhe/1.8.0>. Zama threshold TFHE: <https://eprint.iacr.org/2023/815>, <https://eprint.iacr.org/2025/699>. Poulpy: <https://github.com/poulpy-fhe/poulpy>. OpenFHE: <https://github.com/openfheorg/openfhe-development>.
- Sehrawat, Desmedt, *Access structure hiding secret sharing*, COCOON 2020: <https://arxiv.org/abs/2008.07969>. Sehrawat, Yeo, Desmedt, LWE-based, TCS 2021: <https://arxiv.org/abs/2011.14804>.
- TEE.fail: <https://thehackernews.com/2025/10/new-teefail-side-channel-attack.html>.
