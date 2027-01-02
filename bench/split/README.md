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

**What to read from it.** The gate for drawn groups was about 2 KB for a `split` of 32 bits. By count it is about 1.4 KB for 27 seats, of which 1.2 KB are made ahead, and 4.7 KB for 64 bits
**[calc]**. The check comes on top: its size grows with the logarithm of how much is checked together, so a few gates alone look dear.

**Times.** Each says what one seat's core is busy for. All seats run on one core one after the other, so the caches are shared and the sum is divided by the seats. With `delay` there are
as many threads as seats, and with fewer cores than seats they wait for each other too. In a browser the 50 ms are added up and not waited for.

## Measured 2027-01-02

On a 16-core desktop that had other work (load about 10), 256 of a gate side by side. **Bytes are what one seat sends for one gate, its share of the check in them.**

| gate | 3 named seats | 27 drawn seats | of that, before the input is there (27) | 31 drawn seats |
|---|--:|--:|--:|--:|
| `mul64` | 43 B | 289 B | 70 B | 304 B |
| `split` of 32 bits | 63 B | 1,838 B | 1,483 B | 1,881 B |
| `split` of 64 bits | 98 B | 5,544 B | 4,919 B | 5,616 B |
| `join` into 32 bits | 143 B | 1,448 B | 1,381 B | 1,478 B |
| `join` into 64 bits | 486 B | 4,791 B | 4,701 B | 4,844 B |

- **The gate holds:** a `split` of 32 bits among drawn seats is under 2 KB, so drawn groups need no rule in the compiler against wide comparisons. It is about a third above the count without the check.
- **Rounds rule the time.** With 50 ms for each message, 256 `mul64` take 2.0 s, `split` of 32 bits 5.6 s among 27 seats and 1.8 s among three named ones, and `split` of 64 bits 5.8 s and 2.0 s. A thread for each seat natively and reckoned delays in Chromium agree.
- **A seat's core** (Chromium, 256 gates, ahead and then): `split` of 32 bits takes 96 ms among 27 drawn seats and 9 ms among three named ones. `join` is the dear one for named seats, about 0.25 s, after the input is there.
- Not measured: phones, a real network, and what a browser takes to keep so much in memory.
