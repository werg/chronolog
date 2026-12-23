# Load once, start from there

A proof checker loads its library before it looks at the first proof. That takes seconds, and the proof itself milliseconds. So a program can load once and then **write itself out**: the same module, whose data are its memory as it is after loading. Every instance of that module begins where the loading ended.

- **Making an image is an ordinary run.** The program gets its own module and the library as inputs and writes the image as its output, as a `wasi-cas-v1` derivation. So the image has a hash that anybody can check by running it again, and nothing in Chronolog had to be added for it.
- **An image is an ordinary module.** It is metered, stored and loaded like any other, and each instance is a new one: what one check leaves behind, the next doesn't see.

A resident process has another way to the same end: `fork` from a checkpoint ([DERIVATIONS.md](DERIVATIONS.md)). It takes along the whole state of the process, with its files and in the middle of its work. An image is for programs that are called anew each time, also in a browser or a Worker.

## How to write one

With the crate `guests/self-image`; `guests/self-image/example` is a whole program.

```rust
#[unsafe(no_mangle)]
pub extern "C" fn _start() {              // the run that makes the image
    unsafe { __wasm_call_ctors() };
    load(&std::fs::read("/inputs/library").unwrap());
    if chronolog_self_image::write("inputs/module", "out/output").is_err() { std::process::exit(1) }
}
#[unsafe(no_mangle)]
pub extern "C" fn check() -> i32 { … }    // what the image is for
```

- **`inputs/module` has to be the module that is running.** The program can't see whether it is. Whoever writes down the derivation names the same hash twice.
- **Call `write` from the outermost entry.** What lies on the stack doesn't get into the image, and an instance starts with an empty stack.
- **Whoever uses the image calls neither `_start` nor `_initialize`.** Loading has happened. An image refuses to write another one.
- **What was freed still lies in memory** and gets into the image. A large buffer is best filled with zeros before it is dropped: those cost nothing.
- **The memory is as large as it ever was while loading,** and an image declares that size. A runner's limit counts it, though a device only fills the pages that are used.
- **`random_get` and clocks:** a `wasi-cas-v1` run has no random numbers. A program whose hash tables want some has to seed them itself.

## What doesn't get into an image

A module can hold something outside its memory. That would be lost silently, so it is refused:

| What | Who refuses it |
| --- | --- |
| A global other than the stack pointer that can change | `write` |
| A start function, a second table or memory, segments the code can use | `write` |
| Instructions that change the table in bulk | Every Chronolog runner |
| `table.set` | `assertImageable(module)`. Whoever pins a program that makes images calls it once |
| Open files | Nobody. An instance has none of those the loading run had open |

## With calls that nest deeply

`compileDeepCalls` ([WASM_DEEP_CALLS.md](WASM_DEEP_CALLS.md)) adds a second memory, which `write` refuses. So it comes **after** the image is made: image first, then deep calls. If the loading itself nests too deeply, the deep build of the program does the loading and gets the plain module as `inputs/module`: both have the same first memory at that point.

## What was measured

The AnTT checker with its standard library (7.2 MB of module, 4.7 MB of library), made by a script before this crate existed: 17.7 MB, of which 11.5 MB are the loaded library; 388 MiB declared. On one busy PC, one run each:

| | Start | First check | Check on the next instance |
| --- | --- | --- | --- |
| Node 22 | 12 ms | 91 ms | 7 ms |
| Chromium 158 | 11 ms | 46 ms | 5 ms |
| Firefox 159 | 12 ms | 7 ms | 5 ms |
| WebKit 27.2 (Linux) | 7 ms | 17 ms | 8 ms |
| workerd | 7 ms | 60 ms | 4 ms |

Not tried: a phone, and Cloudflare itself, where 128 MB an isolate count and a Worker has to bring its modules along.
