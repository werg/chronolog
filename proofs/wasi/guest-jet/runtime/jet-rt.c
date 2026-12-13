/*
 * wasm2c runtime for the Chronolog jet guest (RV32IM, RISC Zero).
 *
 * Linear memory is reserved at its declared maximum when instantiated (the rewriter always
 * declares one, clamped to maxMemoryBytes), so memory.grow never fails below the maximum and
 * the data pointer never moves. Untouched pages cost nothing in the zkVM. A trap never returns:
 * the Rust side settles fuel, classifies it exactly as the runtime does and commits the journal.
 */
#include "wasm-rt.h"

extern void* chronolog_jet_alloc_zeroed(uint32_t size, uint32_t align);
extern void chronolog_jet_trap(uint32_t code) __attribute__((noreturn));

void wasm_rt_init(void) {}
bool wasm_rt_is_initialized(void) { return true; }
void wasm_rt_free(void) {}

void wasm_rt_trap(wasm_rt_trap_t code) { chronolog_jet_trap((uint32_t)code); }

void abort(void) { chronolog_jet_trap(0xffffffffu); }

void wasm_rt_allocate_memory(wasm_rt_memory_t* mem, uint64_t initial_pages, uint64_t max_pages, bool is64) {
  if (is64 || max_pages > 65536 || initial_pages > max_pages) chronolog_jet_trap(0xfffffffeu);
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

void wasm_rt_free_memory(wasm_rt_memory_t* mem) { (void)mem; }

void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, uint32_t elements, uint32_t max_elements) {
  table->data = (wasm_rt_funcref_t*)chronolog_jet_alloc_zeroed(elements * (uint32_t)sizeof(wasm_rt_funcref_t), 8);
  table->size = elements;
  table->max_size = max_elements;
}
void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table) { (void)table; }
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
void wasm_rt_free_externref_table(wasm_rt_externref_table_t* table) { (void)table; }
uint32_t wasm_rt_grow_externref_table(wasm_rt_externref_table_t* table, uint32_t delta, wasm_rt_externref_t init) {
  (void)table; (void)delta; (void)init;
  return (uint32_t)-1;
}
