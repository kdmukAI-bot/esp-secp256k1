#ifndef SECP256K1_CONFIG_H
#define SECP256K1_CONFIG_H

/*
 * Embedded build config for ElementsProject/secp256k1-zkp @ d9560e0, compiled as
 * a single-TU amalgamation (src/secp256k1.c) via -DHAVE_CONFIG_H.
 *
 * Derived from embit 0.8.0's own embedded-tuned config
 * (embit/secp256k1/config/libsecp256k1-config.h), trimmed to the Bitcoin-only
 * module set. The zkp/Liquid modules (GENERATOR / RANGEPROOF / SURJECTIONPROOF /
 * MUSIG) are intentionally left disabled here — SeedSigner does not use embit's
 * liquid/ code. Re-enabling them later is a one-line flip below, no re-vendor.
 */

/* --- Enabled modules: exactly what SeedSigner/embit's Bitcoin path needs. --- */
#define ENABLE_MODULE_ECDH 1
#define ENABLE_MODULE_RECOVERY 1
#define ENABLE_MODULE_EXTRAKEYS 1
#define ENABLE_MODULE_SCHNORRSIG 1

/* --- zkp/Liquid modules: disabled (flip to 1 + rebuild to enable). --- */
/* #define ENABLE_MODULE_GENERATOR 1 */
/* #define ENABLE_MODULE_RANGEPROOF 1 */
/* #define ENABLE_MODULE_SURJECTIONPROOF 1 */
/* #define ENABLE_MODULE_MUSIG 1 */

/*
 * 32-bit field/scalar backend + small runtime ECMULT tables. Maps directly onto
 * both ESP32-S3 and ESP32-P4 (both 32-bit). No USE_ECMULT_STATIC_PRECOMPUTATION,
 * so the ecmult tables are computed at secp256k1_context_create() time and live
 * in the context allocation (see the RAM note in the native-secp plan).
 */
#define USE_NUM_NONE 1
#define USE_FIELD_INV_BUILTIN 1
#define USE_SCALAR_INV_BUILTIN 1
#define USE_FIELD_10X26 1
#define USE_SCALAR_8X32 1

#define ECMULT_GEN_PREC_BITS 4
#define ECMULT_WINDOW_SIZE 4

/*
 * Use compile-time precomputed ecmult_gen tables (generated/ecmult_static_context.h,
 * produced once by the vendored src/gen_context.c for this exact PREC/WINDOW config).
 *
 * REQUIRED on this target: without it, secp256k1_context_create() builds the 1024-entry
 * gen table at runtime using ~200 KB of stack-local secp256k1_ge/gej arrays
 * (ecmult_gen_impl.h), which overflows MicroPython's 16 KB mp_task stack (Guru
 * Meditation: Stack protection fault). Static tables move that data to flash .rodata,
 * skip the runtime build entirely (no big stack, no ~64 KB heap table), and make
 * context creation near-instant. The small verify-side ecmult table (WINDOW=4 -> 4
 * entries) is still built at runtime but costs <1 KB stack.
 */
#define USE_ECMULT_STATIC_PRECOMPUTATION 1

#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1

#endif /* SECP256K1_CONFIG_H */
