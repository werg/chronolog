# The gates of the split engine

For whoever makes circuits. Every wire is a word of `k` = 32 or 64 bits, modulo `2^k`, or a bit (`k` = 1).

| Gate | Gives | Kind and bytes in `circuit-mixed-v1` |
| :-- | :-- | :-- |
| `Lin` | `add + Σ c·w`. For bits that is xor | 1 |
| `Dot` | `Σ x·y`, any length. For bits that is and | 2 |
| `Split` | a word's `k` bits, lowest first | 3 |
| `Join` | the sum of bits at rising places, as many as there are | 4 |
| `Low` | the lowest 32 bits of a word of 64 | none: see below |

An input of 32 or 64 bits is one wire, any other as many bits as it has. An output is one word, or a wire for each bit. There is nothing else: comparing, shifting by a hidden
amount, dividing and choosing are made of these.

## The file

`Circuit::read` takes what `secret-compiler mixed` writes (docs/SECRET_PROGRAMS.md §4.3), and is strict: one form for each number, nothing after the end. Where it differs:

- **`Low` isn't in the file.** A `Join` of all 32 bits at places 0 to 31 that are the lowest bits of one `Split`, in order, is read as `Low`. If nothing else uses that `Split`, it is
  dropped. So the compiler need not change for it. A step of its own (say kind 5: `k`, back) would be shorter.
- **No layers.** The plan asks for them. The engine finds them itself: each gate runs as early as it can.
- **No repeated bodies.** The file has none yet, and neither has the engine.
- What no output depends on is left out and costs nothing.

## Prices

What one seat sends, in bytes, without the check **[calc]**. `cost(circuit, group)` gives the exact number with everything in it, and tests hold it against real runs.

| | three named seats | 27 drawn seats | of that, before the input is there |
| :-- | --: | --: | --: |
| `Lin`, `Low` | 0 | 0 | |
| `Dot` of 64 bits, any length | 8 | 114 | 37 |
| `Dot` of 32 bits | 4 | 57 | 19 |
| 64 `Dot`s of bits in one layer | 8 | 114 | 37 |
| `Split` of 64 bits | 54 | 4,740 | 4,290 |
| `Split` of 32 bits | 22 | 1,400 | 1,210 |
| the same, if only the lowest 16 bits are used | 9 | 440 | 370 |
| `Join` into 64 bits | 296 | 4,190 | 4,110 |
| `Join` into 32 bits | 84 | 1,190 | 1,140 |
| an input word of 64 bits, or 64 input bits | 0 | 114 | 37 |

| Layers | three named seats | drawn seats |
| :-- | --: | --: |
| a layer is | 1 round | 2 rounds |
| `Dot` | 1 | 1 |
| `Split`, `h` lowest bits used (64: 8 and 7) | 2 + ⌈log2(h − 2)⌉ | 1 + ⌈log2(h − 1)⌉ |
| `Join` | 2 | 1 |

## What follows

- **A long `Dot` costs as much as a short one.** Put sums into it. Each pair costs reckoning in the check, and no bytes.
- **Only the highest bit that is used counts in a `Split`.** Bits 0 to `h − 1` come without those above. A word that is known to be small is worth splitting low.
- **The sign of 64 bits needs all of them.** Comparing numbers of 32 bits in a word of 32 is less than a third of the price.
- **High places are cheap in a `Join`:** bit `i` is sent modulo `2^(k − i)`, in whole bytes. A bit that only multiplies something is best joined at place 0 once and then used in `Dot`s.
- Bits in one layer go 64 to a message. Many narrow layers cost more than a few wide ones.
- For drawn seats, products before comparisons, and as few comparisons as there can be.
