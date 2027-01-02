# What computing on split data costs

The first measurement of [PRIVATE_COMPUTE_PHASE2-4.md](../../docs/PRIVATE_COMPUTE_PHASE2-4.md) §7, with the engine of `rust/private/engine`: products, `split` and `join`, for three named
seats and for 3, 27 and 31 drawn ones, all seats on this machine.

```sh
cd bench/split
cargo run --release                     # natively: bytes, rounds, time
cargo run --release -- delay 50         # a thread for each seat, 50 ms for each message
cargo build --release --lib --target wasm32-unknown-unknown && npx tsx browsers.ts
# A program of rust/secret, through the compiler
cargo run --release -- file PATH 0 13   # PATH from `secret-compiler mixed`. 0: three named seats, 13: 27 drawn ones
```

Every run opens what came out and compares it with the circuit's plain evaluation, and the rounds with what `cost` says. Bytes are `cost`'s, which the engine's tests hold against
what is sent.

**What to read from it.** The gate for drawn groups was about 2 KB for a `split` of 32 bits. The design counted about 1.4 KB for 27 seats without the check, most of it made ahead. Measured with the
check, and with what it takes to name a liar and go on with another seat, it is 2.2 KB. A few gates alone look dearer: the check's size grows with the logarithm of how much is checked together.

**Times.** Each says what one seat's core is busy for. All seats run on one core one after the other, so the caches are shared and the sum is divided by the seats. With `delay` there are
as many threads as seats, and with fewer cores than seats they wait for each other too. In a browser the 50 ms are added up and not waited for.

## Measured 2027-01-02

On a 16-core desktop that had other work (load about 10), 256 of a gate side by side. **Bytes are what one seat sends for one gate, its share of the check in them.**

| gate | 3 named seats | 27 drawn seats | of that, before the input is there (27) | 31 drawn seats |
|---|--:|--:|--:|--:|
| `mul64` | 43 B | 433 B | 143 B | 470 B |
| `split` of 32 bits | 63 B | 2,193 B | 1,749 B | 2,293 B |
| `split` of 64 bits | 98 B | 6,251 B | 5,521 B | 6,432 B |
| `join` into 32 bits | 143 B | 1,662 B | 1,577 B | 1,725 B |
| `join` into 64 bits | 486 B | 5,352 B | 5,228 B | 5,492 B |

- **The gate is just missed:** a `split` of 32 bits among 27 drawn seats is 2.2 KB. Before a liar could be named it was 1.8 KB: word openings now cost ten elements as products do, and each dealer's masks in the check are kept apart. Three named seats pay nothing for it. No rule against wide comparisons in drawn groups was added.
- **Rounds rule the time.** With 50 ms for each message, 256 `mul64` take 2.0 s, `split` of 32 bits 5.4 s among 27 seats and 1.8 s among three named ones, and `split` of 64 bits 6.1 s and 2.0 s. A thread for each seat natively and reckoned delays in Chromium agree.
- **A seat's core** (Chromium, 256 gates, ahead and then): `split` of 32 bits takes 127 ms among 27 drawn seats and 18 ms among three named ones. `join` is the dear one for named seats, about 0.36 s, after the input is there.
- Not measured: phones, a real network, and what a browser takes to keep so much in memory.
