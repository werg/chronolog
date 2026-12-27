/*
 * wasm2c runtime + fixed-address swap-stack fiber engine for the Chronolog jet guest (RV32IM, RISC Zero).
 *
 * Linear memory is reserved at its declared maximum when instantiated (the rewriter always
 * declares one, clamped to maxMemoryBytes), so memory.grow never fails below the maximum and
 * the data pointer never moves. Untouched pages cost nothing in the zkVM.
 *
 * Multi-process `fork()` / `posix_spawn()` / `proc_exec()` run every Wasm process fiber on a
 * single fixed-address stack (up to `JET_STACK_TOP`) with a single fixed-address `w2c_jet` active
 * struct. Switching or forking saves `[sp .. JET_STACK_TOP]` + callee-saved RV32IM
 * registers (`ra, sp, s0..s11`) onto the heap and restores them at the EXACT same virtual
 * addresses — zero pointer relocation, native RV32IM machine speed for parent and children alike.
 */
#include "wasm-rt.h"

extern void* chronolog_jet_alloc_zeroed(uint32_t size, uint32_t align);
extern void chronolog_jet_dealloc(void* ptr, uint32_t size, uint32_t align);
extern void chronolog_jet_trap(uint32_t code) __attribute__((noreturn));
extern void chronolog_jet_fiber_entry(void) __attribute__((noreturn));

void wasm_rt_init(void) {}
bool wasm_rt_is_initialized(void) { return true; }
void wasm_rt_free(void) {}

void wasm_rt_trap(wasm_rt_trap_t code) { chronolog_jet_trap((uint32_t)code); }

void abort(void) { chronolog_jet_trap(0xffffffffu); }

void wasm_rt_allocate_memory(wasm_rt_memory_t* mem, uint64_t initial_pages, uint64_t max_pages, bool is64) {
  /* All of 4 GiB doesn't fit beside the guest, and its size doesn't fit the 32 bits that it is asked for with. */
  if (is64 || max_pages >= 65536 || initial_pages > max_pages) chronolog_jet_trap(0xfffffffeu);
  mem->data = (uint8_t*)chronolog_jet_alloc_zeroed((uint32_t)(max_pages * 65536u), 16);
  mem->pages = initial_pages;
  mem->max_pages = max_pages;
  mem->size = initial_pages * 65536u;
  mem->is64 = false;
}

uint64_t wasm_rt_grow_memory(wasm_rt_memory_t* mem, uint64_t delta) {
  uint64_t old = mem->pages;
  uint64_t next = old + delta;
  if (next < old || next > mem->max_pages) return (uint64_t)-1;
  mem->pages = next;
  mem->size = next * 65536u;
  return old;
}

void wasm_rt_free_memory(wasm_rt_memory_t* mem) {
  if (mem->data != NULL && mem->max_pages > 0) {
    chronolog_jet_dealloc(mem->data, (uint32_t)(mem->max_pages * 65536u), 16);
  }
  mem->data = NULL;
  mem->pages = 0;
  mem->max_pages = 0;
  mem->size = 0;
}

void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, uint32_t elements, uint32_t max_elements) {
  table->data = (wasm_rt_funcref_t*)chronolog_jet_alloc_zeroed(elements * (uint32_t)sizeof(wasm_rt_funcref_t), 8);
  table->size = elements;
  table->max_size = max_elements;
}

void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table) {
  if (table->data != NULL && table->size > 0) {
    chronolog_jet_dealloc(table->data, table->size * (uint32_t)sizeof(wasm_rt_funcref_t), 8);
  }
  table->data = NULL;
  table->size = 0;
  table->max_size = 0;
}

/* table.grow is table bulk (0xFC 15), which the rewriter rejects. */
uint32_t wasm_rt_grow_funcref_table(wasm_rt_funcref_table_t* table, uint32_t delta, wasm_rt_funcref_t init) {
  (void)table; (void)delta; (void)init;
  return (uint32_t)-1;
}

void wasm_rt_allocate_externref_table(wasm_rt_externref_table_t* table, uint32_t elements, uint32_t max_elements) {
  table->data = (wasm_rt_externref_t*)chronolog_jet_alloc_zeroed(elements * (uint32_t)sizeof(wasm_rt_externref_t), 8);
  table->size = elements;
  table->max_size = max_elements;
}

void wasm_rt_free_externref_table(wasm_rt_externref_table_t* table) {
  if (table->data != NULL && table->size > 0) {
    chronolog_jet_dealloc(table->data, table->size * (uint32_t)sizeof(wasm_rt_externref_t), 8);
  }
  table->data = NULL;
  table->size = 0;
  table->max_size = 0;
}

uint32_t wasm_rt_grow_externref_table(wasm_rt_externref_table_t* table, uint32_t delta, wasm_rt_externref_t init) {
  (void)table; (void)delta; (void)init;
  return (uint32_t)-1;
}

/* --- Cloning helpers for fork() ------------------------------------------------------------ */

void chronolog_jet_clone_memory(wasm_rt_memory_t* dst, const wasm_rt_memory_t* src) {
  dst->pages = src->pages;
  dst->max_pages = src->max_pages;
  dst->size = src->size;
  dst->is64 = src->is64;
  uint32_t cap = (uint32_t)(src->max_pages * 65536u);
  dst->data = (uint8_t*)chronolog_jet_alloc_zeroed(cap, 16);
  if (src->data == NULL || src->size == 0) return;
  /* Sparse 4 KiB page copy: zero pages stay untouched in zkVM memory. */
  uint32_t total = (uint32_t)src->size;
  for (uint32_t off = 0; off < total; off += 4096u) {
    uint32_t chunk = (total - off) < 4096u ? (total - off) : 4096u;
    const uint32_t* words = (const uint32_t*)(src->data + off);
    uint32_t nwords = chunk / 4u;
    uint32_t any = 0;
    for (uint32_t i = 0; i < nwords; i++) {
      any |= words[i];
    }
    if (any != 0) {
      wasm_rt_memcpy(dst->data + off, src->data + off, chunk);
    }
  }
}

void chronolog_jet_clone_funcref_table(wasm_rt_funcref_table_t* dst, const wasm_rt_funcref_table_t* src) {
  dst->size = src->size;
  dst->max_size = src->max_size;
  uint32_t bytes = src->size * (uint32_t)sizeof(wasm_rt_funcref_t);
  dst->data = (wasm_rt_funcref_t*)chronolog_jet_alloc_zeroed(bytes, 8);
  if (src->data != NULL && bytes > 0) {
    wasm_rt_memcpy(dst->data, src->data, bytes);
  }
}

void chronolog_jet_clone_externref_table(wasm_rt_externref_table_t* dst, const wasm_rt_externref_table_t* src) {
  dst->size = src->size;
  dst->max_size = src->max_size;
  uint32_t bytes = src->size * (uint32_t)sizeof(wasm_rt_externref_t);
  dst->data = (wasm_rt_externref_t*)chronolog_jet_alloc_zeroed(bytes, 8);
  if (src->data != NULL && bytes > 0) {
    wasm_rt_memcpy(dst->data, src->data, bytes);
  }
}

/* --- Fixed-address swap-stack fiber engine (RV32IM ILP32) ---------------------------------- */

/*
 * Processes run on the lower part of the guest's own stack, which ends at 0x00200400 (`STACK_TOP` of
 * risc0-zkvm-platform). Nothing is below it, and the zkVM refuses every access under 0x00010000: a program that
 * recurses too far traps there, and proves nothing. An array of its own would have other data below it.
 * The upper 512 KiB are the scheduler's, whose depth no program decides.
 */
#define JET_STACK_BOTTOM 0x00010000u
#define JET_STACK_TOP 0x00180400u

typedef struct {
  uint32_t ra;
  uint32_t sp;
  uint32_t s0;
  uint32_t s1;
  uint32_t s2;
  uint32_t s3;
  uint32_t s4;
  uint32_t s5;
  uint32_t s6;
  uint32_t s7;
  uint32_t s8;
  uint32_t s9;
  uint32_t s10;
  uint32_t s11;
} jet_fiber_regs_t;

static void jet_fiber_trampoline(void) {
  chronolog_jet_fiber_entry();
}

void jet_fiber_init_regs(jet_fiber_regs_t* regs) {
  regs->ra = (uint32_t)(uintptr_t)&jet_fiber_trampoline;
  regs->sp = JET_STACK_TOP;
  regs->s0 = 0;
  regs->s1 = 0;
  regs->s2 = 0;
  regs->s3 = 0;
  regs->s4 = 0;
  regs->s5 = 0;
  regs->s6 = 0;
  regs->s7 = 0;
  regs->s8 = 0;
  regs->s9 = 0;
  regs->s10 = 0;
  regs->s11 = 0;
}

uint32_t jet_fiber_stack_used(const jet_fiber_regs_t* regs) {
  if (regs->sp < JET_STACK_BOTTOM || regs->sp > JET_STACK_TOP) {
    chronolog_jet_trap(0xfffffffdu);
  }
  return JET_STACK_TOP - regs->sp;
}

void jet_fiber_save_stack(const jet_fiber_regs_t* regs, uint8_t* dst, uint32_t len) {
  if (len == 0) return;
  wasm_rt_memcpy(dst, (const void*)(uintptr_t)regs->sp, len);
}

void jet_fiber_restore_stack(const jet_fiber_regs_t* regs, const uint8_t* src, uint32_t len) {
  if (len == 0) return;
  wasm_rt_memcpy((void*)(uintptr_t)regs->sp, src, len);
}

#if defined(__riscv) && (__riscv_xlen == 32)
__asm__(
  ".section .text.jet_fiber_switch, \"ax\", @progbits\n"
  ".globl jet_fiber_switch\n"
  ".type jet_fiber_switch, @function\n"
  "jet_fiber_switch:\n"
  "  sw ra,   0(a0)\n"
  "  sw sp,   4(a0)\n"
  "  sw s0,   8(a0)\n"
  "  sw s1,  12(a0)\n"
  "  sw s2,  16(a0)\n"
  "  sw s3,  20(a0)\n"
  "  sw s4,  24(a0)\n"
  "  sw s5,  28(a0)\n"
  "  sw s6,  32(a0)\n"
  "  sw s7,  36(a0)\n"
  "  sw s8,  40(a0)\n"
  "  sw s9,  44(a0)\n"
  "  sw s10, 48(a0)\n"
  "  sw s11, 52(a0)\n"
  "  lw ra,   0(a1)\n"
  "  lw sp,   4(a1)\n"
  "  lw s0,   8(a1)\n"
  "  lw s1,  12(a1)\n"
  "  lw s2,  16(a1)\n"
  "  lw s3,  20(a1)\n"
  "  lw s4,  24(a1)\n"
  "  lw s5,  28(a1)\n"
  "  lw s6,  32(a1)\n"
  "  lw s7,  36(a1)\n"
  "  lw s8,  40(a1)\n"
  "  lw s9,  44(a1)\n"
  "  lw s10, 48(a1)\n"
  "  lw s11, 52(a1)\n"
  "  mv a0, a2\n"
  "  ret\n"
  ".size jet_fiber_switch, .-jet_fiber_switch\n"
);
#else
uint32_t jet_fiber_switch(jet_fiber_regs_t* save_out, const jet_fiber_regs_t* load_in, uint32_t ret_val) {
  (void)save_out; (void)load_in; (void)ret_val;
  abort();
}
#endif
