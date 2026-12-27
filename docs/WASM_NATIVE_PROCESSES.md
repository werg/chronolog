# Wasm-native proofs of runs with files and several programs

Status: runs with arguments, environment, files, clocks and descriptors have proofs (`stated::prove_process`), also when they start other programs, fork, wait, and use pipes, sockets, signals and shared memory. So have runs that load libraries, and runs with threads. Hidden sets of programs are designed here and have no proofs yet. It belongs to the prototype in [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md).

A proof shows the same name as the reference gives ([RUN_STATEMENT.md](RUN_STATEMENT.md)), or there is no proof. The reference is `proofs/system`, and `proofs/system/cases.json` is the measure: 183 of its cases have a name. The 151 of them that the compiled reference follows were proved one by one, checked, and had the reference's name. `examples/cases.rs` does that again: `PROVE=1 cargo run --release --example cases [=name]..`. With `REQUESTS=folder` it takes recorded commands instead.

## The choice: prove the reference's own system

There were two ways to have the system between programs: tables of our own for each call, or the reference's Rust code, compiled to WebAssembly and run as a trusted module in the same machine. `seal/` and `seal/translate` do the second already for smaller jobs.

We took the second. The reference's system has about 100 calls, a virtual file system, a schedule, pipes, sockets, signals, locks and shared memory. Written again as tables, every one of them would be a chance to prove something that the reference doesn't say. Run as it is, there is one text for all provers.

Before it was built, records of programs' calls were run through the reference's core in our machine. That gave the cost of the system alone:

- Every run pays about 50,000 steps before its first call and after its last: reading what it is asked, the question's leaves, the first process and its end, the answer's leaves.
- A call takes 4,000 to 20,000 steps, most of them for text: paths, JSON, UTF-8.
- A fork takes about 450,000 steps for each 64 KiB of memory, and nearly all of that counts the pages that aren't zero, for which the reference charges.

| Case | What it does | Steps | Proof, 8 cores of the ARM machine |
| --- | --- | --- | --- |
| `file-locks` | one program, locks on files | 225,442 | 3.6 s |
| `posix-paths-outside` | paths | 322,583 | 5.6 s |
| `posix-links-times` | links and times of files | 548,368 | 8.4 s, two shards |
| `drive-write` | reads and writes files | 601,699 | 11.9 s, two shards |
| `spawn-json` | a program starts another one | 453,580 | 5.5 s, 4 cores of an x86 machine, as below |
| `pipeline-sealed` | three programs with pipes | 313,359 | 10.6 s, two shards |
| `echo hello` | the shell of the sandbox | 1,294,025 | 13.4 s, three shards |
| `cp README.md R2.md` | the shell of the sandbox, with files of its packages | 1,856,442 | 18.8 s, four shards |

A shard has 1.2 to 1.4 MB and is checked in about 0.3 s. The system has 305,000 lines. The lines of each module are pinned under a root of its own, which a checker has as a constant (the system's) or from elsewhere ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)), and a run only pays for those that it reads.

So there are two profiles. A run of one program that uses only arguments, input, outputs and `proc_exit` keeps the closing module of today (`seal.wasm`), which costs less. Everything else has the system (`system.wasm`). Which of the two it was shows.

The verifier has the system's lines, because they belong to what a proof is checked against, public or hidden. `system.wasm` is built from `proofs/system/core` and the loop in `proofs/system/compiler/src/exec.rs`, which `seal/system/build.rs` takes over word for word. The build gives the same bytes in any folder, and `seal/build.sh --check` fails when the reference has changed and the module hasn't.

## One machine, many programs

**The system runs from the first line to the last.** It reads what the run is asked, starts the first process, answers calls, and says the name at the end. Its loop over processes is that of `exec.rs`. Only what an instance is differs: instead of an interpreter's state it is a number.

**A process is two numbers in the frame word.** The word that says where a frame lies has 64 bits, and slots need 30 of them. The next 14 say whose slots and globals (*S*), and the 14 above whose memory (*M*). A slot's cell, a process's own global and a byte of its memory then have these numbers in their addresses. A program's lines can't name another process: they only add a fixed amount to the lowest 30 bits, and every other change of the word is a line of the system. Two threads are two *S* with one *M*.

- An address of memory gets the *M* of the frame, by one `&` in the rows of loads and stores.
- The system's own memory lies below 2 GiB. Its addresses from 2 GiB on are the memory of the process whose *M* its frame has. So the reference's code gets a program's memory as the slice that it expects. A process with 2 GiB or more of memory is refused.
- Slots end before bit 29 of the frame's place, and no cell of a slot has that bit. A chain of calls that goes too deep therefore ends in no cell of anybody, before it could reach the next number.

**Going between them.** Before a call, a program's line puts the arguments, the number of the call, its frame, its time and the line to come back to into cells that only lines name, and goes to the system. The system goes back by one line that takes the next line and the frame from slots. A program's line can't do this to a line of its choice, because the lowering makes no such line, and for a hidden program the translation shows that. A call has a frame of its own, as before, so one from the deepest frame that the rules allow still has no proof.

**The system sees how much fuel a program has used.** The time word says it: a row adds its line's fuel, above the bits that count rows. A line has four bits for this, and a block that costs more, or an instruction whose cost depends on a length, gets one line that adds the rest. The sum may not overflow, which the row shows. So a run can use less than 2^31 fuel, whatever its limit says, and has fewer than 2^29 steps, which the verifier counts by the sizes of the tables.

**No fuel left.** As today the prover may stop a program anywhere, and the system takes it only if more was used than allowed. The reference never says how much more it was. A program can't have made a call in between, because at each call the system would have seen it.

## Starting and forking: cells are inherited

A new process has a program's first memory and globals, and a forked one those of its parent. Both are one mechanism, and neither copies anything.

Slots, globals and memory lie in regions of 2^30 cells, each at a multiple of that. A line that only the system has says: the region *to* is what the region *from* was at time *T*. When a process first touches a cell there, a row opens it with the value that the same cell of the other region has at *T*. The row reads that cell at *T*, as any access would. So the memory argument, which shows for each read that it takes the last value before it, shows here that the copy is exact. Cells that nobody touches cost nothing.

- **Each region is born once.** All births of a kind of region form one line, in which each one says which was before it and is greater. The line begins above the regions that the verifier gives, and ends at a number that nobody else has, which the system bears last of all. Whether a birth is there twice therefore doesn't rest on the system's code.
- **Each cell is opened once.** Two rows for the same cell would read the parent's cell at the same time. The accesses of a cell are one line of rising times, and that has each time once.
- **Nothing else opens such a cell.** The spaces whose cells begin with zero or with the program's data are given by the verifier, and no region that is inherited lies in them. A page that a process adds has rows of its own, which need the time when it was added. If the parent added a page after *T*, its cells weren't there at *T*, and there is nothing to read.
- **A program's first state** belongs to a number that the verifier gives it. The first instance of a program is that state itself; that no second one takes it is what the system's own code sees to. Every other one inherits from it as it was before the run: a run begins at time 2^14, and the earlier times are for this, one for each number.
- **A fork of a fork** reads a cell that is itself inherited, and so on.

**Tables of functions** are a region like memory, one for each instance, and a child inherits them in the same way. An entry has two words: the type of the function, as a number that is the same in all modules, and where it begins, with the number of its module.

## Libraries that a program loads

A library is one more module of the run, with lines and globals of its own. It has the memory, the table, the stack and the fuel of the process that loads it. Which libraries a run may load is part of what a verifier knows, like the programs that it may start: files with a `dylink.0` section among the modules given to `stated::process`.

**Who does what.** The system answers `dlopen`, `dlsym`, `dlclose`, `dlerror` and `dl_param_counts` by the reference's rules (`seal/system/src/linker.rs` after `proofs/system/core/src/dylink.rs`): the same order of files, charges, handles and messages. It finds a library by the hash of the file, and the verifier's facts say what that module has and wants. What an engine does when it makes an instance, the library's own lines do in one function (`setup`), with values that the linker hands over: cells for its imports, its globals, its entries of the table.

**Calls into the program.** The linker needs the program's `aligned_alloc`, relocations and constructors. So the lines that called the linker wait in a loop: the system either gives an answer, or says what to call first and in which way. Such a call can't be interrupted, as in the reference.

**Calls between modules.** An import of a library is a cell that says where the function begins, set by `setup`. Such a call and one through the table are the same line, and the word that it writes to come back by has the module's number too.

**A library that the runtime refuses** has a proof of that too. What isn't a library at all is refused when the file is read. One that waits by itself (`memory.atomic.wait32`) is refused only after every name is found that it and the others want, so for such a one the facts have its names, and what the runtime says.

**Atomic instructions of a library** become ordinary ones by the core's own pass (`proofs/system/core/src/side_atomics.rs`), with the bytes that the runtime makes.

**A library has two forms**, one for programs with the global for exceptions and one for those without, and both go by one hash. A run has each that a program in it may need: a program that loads libraries counts, whichever kind it is, and no other. The facts of a library say which form it is and those of a program whether it has the global. The system takes the form that fits, before it reads anything else of the library, and where there is none the run ends without a proof. So it doesn't matter that nobody sees which form a hidden or folded proof brought (`CoreCtx::library`; the tests are `a_library_has_the_form_that_its_program_wants` and `a_run_has_both_forms_of_a_library`).

**A module has one number in a run.** So a run in which two processes load the same library works, since their cells differ by the process, and one that loads one file twice under two paths in one process has no proof.

## Threads

**A thread is an owner of its own with the memory of its process.** The two numbers in the frame word allow that as they are: *S* is the thread's and *M* the process's. So its slots, and the globals that belong to an owner, are its own, and memory and tables are shared. It inherits the globals as they are when it is started, by the same row as a fork's, and begins in the first frame at the line for `wasi_thread_start`.

**Who runs.** The system has the reference's own schedule and goes from one thread to another only where the program came back to it: at a call that waits, or where its turn is over. The program's lines need nothing for this but what turns of processes need. When the first thread returns, the program ends, and so it does when the last one ends.

**Atomic instructions** don't come here: the rules know none, and the runtime's `lowerWasmThreads` makes ordinary ones of them before the rules see a module.

**Threads and libraries together.** Threads share a library's globals in the reference, while each has the program's for itself. So a library's globals belong to the memory and to the module's number, and a program's to the owner. Libraries can be loaded before and after threads begin.

## The drive

A run says what it read, not from which drive: `reads` has every path that it looked up with the digest of what was there, every listing, and answers of the log and of accounts. Who checks a proof compares this with a drive that it knows. So the proof needs no path to the root of a state tree, and neither do the older provers. `effects` has what a run wrote and what it asks the log to do. `state` is empty for a process. All of these fields are made by the reference's own code.

**What a file holds** is bound by `pageRoot`, a tree over pages of 64 KiB that are hashed with SHA-256. The system hashes each page that is read. The hash is part of the entry's digest and of the drive's format, so the cheaper BLAKE3 row can't take its place without another format. The state tree above it is BLAKE3 and isn't needed here.

The reference refuses files over 16 MiB, and so does this.

## Programs from the drive

**In the open.** `grants` lists the programs that a run may start, by the hash of their bytes. The verifier has these modules, lowers all of them itself into one list of lines, and tells the system for each: its hash, its first line, its pages, and what the reference asks of it (whether its segments fit, whether it has a start, whether it can stop inside of a call, or that the rules reject it). No byte of a module is hashed inside of the proof. A program that the rules reject has no lines. The run's name then says `module_rejected`, or whatever the parent does with that.

**What the system is told of a module** (`Facts` in `seal/system`, `known` in `src/stated.rs`). Cells of 8 bytes. Cell 0 has the number of places in its lower 32 bits. Place *i*, from 0 on, begins at cell (*i* + 1) · 2^20 and is the module with the number *i* + 1, whether or not it has lines. The program that the run begins with has place 0. Nothing in a place says its number, so what stands there is the same wherever the module is.

| Cells | What |
|---|---|
| 4 | the module's hash |
| 1 | flags: 0 the rules admit it, 1 its segments fit, 2 it has a start, 3 it can't stop inside of a call when it comes first, 4 the same as a child, 5 it exports its memory, 6 it has a memory, 7 its lines are there, 8 it exports `wasi_thread_start`, 9 it is a library |
| 2 | pages of memory, at first and at most |
| 3 | its first line, its first frame, and the line where a thread begins, each without the module's number |
| 1 | the table that it shares with libraries, plus one |
| 1 and more | imports: how many, and for each its module, its name and how many parameters it has |
| 1 and more | how many bytes follow for the linker, and those |

A text is its length in bytes and then whole cells. A module that the rules reject has zeros in the eight cells after its hash, and a library has only flag 9 there. A place of nothing but zeros is one for a module that nobody has.

**Hidden.** A hidden program today is a file with one commitment, and a translation shows once that it comes from a module. Here the file has all programs of the run, and the translation compiles the whole set. A set is translated once and serves all runs that may start these programs. The commitment says nothing of how many there are.

**How much a proof can hold.** The numbers of lines have room for about 15 million. The CPython of the sandbox (3.13, without the newer exceptions) is 1,025,000 lines, and the system 305,000. A proof puts all lines into a table, whether they ran or not, so for short runs of large programs the table costs more than the run. It could be shared by all runs of a program, by committing to it once. That is a matter of its own.

The runtime lowers a program with WebAssembly's exceptions before it asks for a proof. A library with them is a file of the run, so its proof lowers it itself (`proofs/system/core/src/exceptions.rs`), to the same bytes as the runtime.

## What hiding leaves open

As for a run of one program, only the class of the size and the number of shards show. All processes, calls and files are rows of the same tables, so their number shows only in that. That there is a system at all shows, as said above.

**The programs that a run may start show today, also with a salt.** The verifier makes the system's facts and lines from their modules, so whoever checks a proof has to be told which they are. Hidden sets of programs close this: then a commitment stands for all of them, and says nothing of how many there are.

The number of proofs that a run took could show in how it is folded; that belongs to `zk_verify` and is not part of this.

## What a cheating prover could try

Each line has a test that makes these rows, in the manner of `tests/cheats.rs`, against an open and a hiding proof.

| Border | Attempt | What stops it |
| --- | --- | --- |
| program and system | a program goes to a line of the system, or to its own with another frame | only the system's lines and the lowering's one form of a call do so |
| | a call with other arguments, another number or less fuel than it had | these are cells like all others, and the fuel is in the time |
| | an answer that the system didn't give, or that another process got | same; the line that comes back reads the cell that the system wrote |
| memory | a program reads or writes memory of another | *M* comes from its frame, which it can't change |
| | an address of the system that lands in the wrong memory | the bit that chooses is part of the sum that the row shows |
| fork and start | a child's cell with another value than its parent's at *T*, before *T* or after it | the row reads the parent's cell at *T* |
| | a cell of a child opened as zero | no space that begins with zero has it |
| | a cell of a child opened twice | the parent's cell has only one access at *T* |
| | a page of the child that the parent added later | the page's time |
| | a region that is born twice, or is there already | the line of births rises |
| | a birth that the system didn't say, or one with another time | a row of inheritance looks up the line's message, which has *T* |
| | fewer pages counted for the charge | the system reads them |
| order | another process runs first, or a wait ends early | the system's own code decides, in proved steps |
| fuel | a program is stopped with fuel left; the sum overflows | the system compares; the row has no carry |
| drive | a file with other bytes, an entry that wasn't read, a read that isn't named | the system hashes what it is given, and makes `reads` |
| libraries | an entry, or a way back, with the number of another module | it is the value of a cell, which only the lines that wrote it decide |
| | a library reads or writes a global of the program that isn't shared | its lines are the verifier's, and name cells by their module's number |
| | a file with other bytes than the library | the system looks modules up by the hash of the file |
| programs | another program than the one that was asked for, or facts of another | the facts are the verifier's, or in the committed file |
| | a set of programs with one that isn't a module's | the translation of the whole set |

## What is refused

Everything that the reference refuses, and besides:

- `zk_verify`, until such a proof can be folded in.
- Libraries that write to a table with an instruction or have passive data, or that want a global which isn't a 32-bit number. A function's type has the same number in every module (`lower/src/tables.rs`): up to 19 parameters and results are spelled out in it, and longer types are counted by rows of the same kind. A library is refused if its table has a type with too many such rows, more than seven. The same goes for programs that write to their own table and then load a library.
- One library under two paths in one process.
- A library in place 32 of the run or later that a program loads. Its lines have five bits for the number of their module, and further on two libraries of a process would share their globals. A module's root says nothing of its place, and whoever proves gives the order, so the linker itself refuses it (`Linkable::file`; the test is `libraries_in_far_places_dont_share_their_globals`). `stated::in_order` has all libraries first, so a run can know 30 of them, or 15 if it has programs with exceptions and without. The reference lets a process load 1024.
- A library that another one's constructor loads, unless it was loaded before, and one that a program loads from a depth of more than about 65,000 calls. What the linker calls begins 505 frames before the last (`LiveInstance::guest`), so that it ends where the runtime has no more room for it, and there somebody else has those frames.
- A process with 2 GiB of memory or more, a run that uses 2^31 fuel or more, calls of the system from the deepest frame, and a program that has more lines than there are numbers for (about 15 million).

These shared cases have a name by the reference's interpreter, and its compiled form, which this follows, refuses them:

| Cases | Reason |
| --- | --- |
| `large-file` | a changed file over 16 MiB or the memory limit |
| `log-device`, `log-in-the-root` | the log as a device or as files |
| `memory-missing`, `memory-empty` | a call of a program without memory |
| `spawn-request-fuel-fraction`, `spawn-request-fuel-unsafe` | a request in JSON with a number that isn't whole or is too large |
| `posix-cannot-start` | the start of a program that can't start |
| `posix-holds-much` | a run that may hold more than 1 GiB in files |
| `posix-early-time` | a time of a file before 1970 |
| `package-both`, `package-form`, `package-inodes` | packages in an unusual form, and listings by their order |
| `drive-blob-size` | a file whose size isn't what its entry says |
| `libraries-forked`, `libraries-other-type` | a fork after a library was loaded, and a library that wants a function of another type than there is |

Whoever wants a proof is told why there is none: the system says it at the border before it stops (`Border::Refused`), in the reference's words where that refuses a run too. Nothing hangs on that text.

A proof tells the difference between "refused" and "false" as little as before: there is none in either case.

## The order

1. The machine: numbers of processes in the frame, fuel in the time, the call to the system. Done.
2. The system with one process: environment, grants, clocks, random numbers, the drive. Done.
3. Several programs: `chronolog_proc.spawn`, `posix_spawn`, exec, waiting, budgets, pipes. Done.
4. Fork, and turns that end inside a computation. Done.
5. Loaded libraries (`tests/libraries.rs`). Done.
6. Threads (`tests/threads.rs`). Done.
7. Hidden sets of programs.

Each stage is compared with the reference on the shared cases and on random programs, and brings its tests for cheats (`tests/process.rs`, `tests/ends.rs`), in the open and hiding.
