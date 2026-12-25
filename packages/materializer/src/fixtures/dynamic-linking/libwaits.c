// A library that waits with the instruction itself, which only the C library of the program may.
int waits(int *at) { return __builtin_wasm_memory_atomic_wait32(at, 0, -1); }
