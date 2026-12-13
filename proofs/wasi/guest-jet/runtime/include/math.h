/* The libm subset wasm2c output calls. The guest supplies IEEE-exact implementations. */
#pragma once
#define NAN __builtin_nanf("")
#define INFINITY __builtin_inff()
#define isnan(x) __builtin_isnan(x)
#define signbit(x) __builtin_signbit(x)
double floor(double); float floorf(float);
double ceil(double); float ceilf(float);
double trunc(double); float truncf(float);
double nearbyint(double); float nearbyintf(float);
double fabs(double); float fabsf(float);
double sqrt(double); float sqrtf(float);
/* Sign transfer is a bit operation; the builtins lower to integer code on RV32IM. */
#define copysign(x, y) __builtin_copysign((x), (y))
#define copysignf(x, y) __builtin_copysignf((x), (y))
