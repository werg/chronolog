/* wasm-rt.h names jmp_buf in a typedef; the jet runtime never jumps (traps end the guest). */
#pragma once
typedef long jmp_buf[1];
