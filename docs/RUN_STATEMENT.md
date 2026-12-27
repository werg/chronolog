# One statement about a run

"This program, given this, did that" is said in many places: a derivation and its claim, the journal of a public process proof and that of a sealed one, the answers of programs that check other runs, and a batch program's verdict. Each has its own fields, its own encoding, and its own words for what stands behind it. This is the one statement that takes their place.

Status: processes go by it everywhere. The form is in Rust (`proofs/system/run-statement`) and TypeScript (`@chronolog/canonical`), and RISC Zero, SP1 and the prototype of Wasm-native proofs
([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)) give a run the same name. So do the programs that check other runs. Batch programs, contracts and reducers have no such name yet; the last section says what is left. What a process
puts into each field is in [WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md#the-statement).

## The form

A run has 16 fields. Each becomes a leaf. The first eight are the question, the others the answer, and the hash over both is the run's name.

| | Field | Its bytes |
| --- | --- | --- |
| 0 | `program` | the module's hash, 32 bytes |
| 1 | `rules` | the interpreter and the version of its rules, as text: `wasi-proc-v3.1 chronolog-wasm-rules/v3` for a process. Whoever changes what a run does gives them another name, and whoever reads a run compares it (`PROCESS_RULES`) |
| 2 | `args` | each argument and a zero after it, as the program gets them |
| 3 | `input` | standard input as it is |
| 4 | `environment` | the time in milliseconds (8 bytes, lowest first), the id that random numbers come from, the folder, and each variable as `name=value`; a zero after each text. Variables are in the order of their names' bytes |
| 5 | `grants` | what it may start, read and write besides. Empty: nothing |
| 6 | `limits` | the most fuel and the most bytes of memory, 8 bytes each, lowest first |
| 7 | `place` | what it is for: a log and a topic, for instance |
| 8 | `outcome` | how it ended (1 byte: `RUN_ENDS`), the exit code (4) and the signal (1) |
| 9 | `stdout` | as it is, text or not |
| 10 | `stderr` | |
| 11 | `effects` | what it asks the log to do. Empty: nothing |
| 12 | `reads` | what it read of drives, logs and accounts. Empty: nothing |
| 13 | `state` | what it left behind for the next run. Empty: nothing |
| 14 | `fuel` | all that it took, and how much of that was for its instructions, 8 bytes each, lowest first. The second is zero if it didn't exit |
| 15 | `given` | other proofs that it took: for each the image or key (32 bytes) and the SHA-256 of what it shows (32). Empty: none |

- **A leaf** is the SHA-256 of a block of 64 bytes and then the field's bytes. The block has a key of 32 bytes, `chronolog/run/v1`, the field's number and its length (8 bytes each, lowest first). So no field can pass for another, and none for a longer one.
- **A key** is the SHA-256 of the run's salt and the field's number. The salt of a public run is zero, so everybody has its keys. Any other salt hides all fields: whoever has one field's key and bytes can check that field and learns nothing of the others.
- **There is no public and no sealed form.** A public run is one whose fields are all open.
- **The question** is the SHA-256 of the first eight leaves, **the answer** that of the others, and **the run's name** the SHA-256 of these two. Two devices that answer the same public question compare answers.
- **A proof shows the name and nothing else.** Whoever checks it has the 16 leaves too, and has those fields opened that matter to them: `place` and `rules` always, or the proof could have been made for another use or by other rules.

The fields hold bytes that a program can hash as they lie there. Only `grants`, `effects` and `reads` are JSON if they aren't empty, since they are lists of things with names. The form before this one was JSON with hex inside, and a proof of a small run spent 90% of its steps on writing it. `private-balance` with its journal took 173,804 steps, with its name 32,319.

## What stands behind it

A statement says nothing about why to believe it. That comes beside it, and always by name. These are the names that the runtime's answers have already (`DerivationBasis`), and there are no others:

| | |
| --- | --- |
| `executed` | this device ran it itself |
| `claimed` | members said so, by ordinary commands. Whose word counts, and how many, is for the reader's policy |
| `proven` | a proof system, its version or image, and the proof. Whether it hides anything belongs to the name |

Nothing takes the place of another by itself. Who asks for `proven` gets a proof or a refusal. A run that took other runs as shown says so in `given`, so a claim can't hide inside of a proof.

## The order

1. Done: the form, and Wasm-native proofs that show it.
2. Done: the processes' rules (`proofs/system/core`), the runtime's statement and both older proof systems, and the programs that check other runs (`run-axioms`, `private-history`, `root-follows`, `kept-code`,
   `bound-code`, `private-state`).
3. Done: the log. Members speak by commands alone, and the signed attestation beside the log is gone ([claims](DERIVATIONS.md#claims)). A claim has no field for the run's name. Its derivation is the question,
   its read set and output are the answer, and a proof offered for that derivation is held against these. They are roots, so whoever takes a claim can fetch what it names; a name alone would not give them that.
4. Steps of batch programs, contracts and reducers: the entry is `input`, what they read is `reads`, the new root is `state`. This comes with the first prover of such steps. Until then nobody would check the name, and replicas compare roots.
