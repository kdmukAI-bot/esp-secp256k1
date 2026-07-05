# esp-secp256k1

Native **libsecp256k1** as an ESP-IDF component + MicroPython C module, for ESP32
(S3 / P4) firmware.

It provides the top-level `secp256k1` module that [embit](https://github.com/diybitcoinhardware/embit)
imports on MicroPython (`from secp256k1 import *`), exporting the un-prefixed wrapper
names embit expects (`ec_pubkey_create`, `ecdsa_sign`, `schnorrsig_sign`,
`ecdsa_sign_recoverable`, `ecdh`, …). Without it, embit falls back to its pure-Python EC
implementation, which is **~65× slower** for real 256-bit keys (measured on an ESP32-P4:
`ec_pubkey_create` ≈ 3.8 ms native vs ≈ 250 ms pure-Python).

This is the modern, CMake/zkp successor to
[`diybitcoinhardware/secp256k1-embedded`](https://github.com/diybitcoinhardware/secp256k1-embedded):
it vendors the zkp fork via a submodule, uses ESP-IDF's CMake component model (not legacy
Make), and fills in the wrappers that helper omits (`ecdh` + the full ECDSA recovery set).

## What's inside

```
esp-secp256k1/
├── secp256k1-zkp/                 # submodule → ElementsProject/secp256k1-zkp @ d9560e0
├── config/
│   └── libsecp256k1-config.h      # embedded build config (see below)
├── generated/
│   └── ecmult_static_context.h    # precomputed ECMULT gen table (see "Static tables")
├── CMakeLists.txt                 # the ESP-IDF component (amalgamation build)
├── mpy/
│   └── modsecp256k1.c             # the MicroPython binding (module `secp256k1`)
└── micropython.cmake              # usermod fragment a consumer include()s
```

## Provenance / pin

The submodule pins **ElementsProject/secp256k1-zkp @ `d9560e0`** — the exact commit embit
0.8.0 vendors — for ABI parity with embit's expectations. The config header is embit's own
embedded-tuned config, trimmed to the Bitcoin-only module set: **ECDH, RECOVERY, EXTRAKEYS,
SCHNORRSIG**. The zkp/Liquid modules (GENERATOR / RANGEPROOF / SURJECTIONPROOF / MUSIG) are
one flag-flip away in `config/libsecp256k1-config.h` — no re-vendor needed to enable them.

The build uses the 32-bit field/scalar backend (`USE_FIELD_10X26` / `USE_SCALAR_8X32`) and
small ECMULT tables (`ECMULT_WINDOW_SIZE 4`, `ECMULT_GEN_PREC_BITS 4`), which map onto both
ESP32-S3 and ESP32-P4.

## Static ECMULT tables (required on-target)

`config/libsecp256k1-config.h` defines **`USE_ECMULT_STATIC_PRECOMPUTATION`**, and the
precomputed table is checked in at `generated/ecmult_static_context.h`. This is **required**
on MicroPython: without it, `secp256k1_context_create()` builds the 1024-entry generator
table at runtime using ~200 KB of stack-local arrays, which overflows MicroPython's 16 KB
task stack (Guru Meditation: stack protection fault). Static tables move that data to flash
`.rodata`, skip the runtime build entirely (no big stack, no ~64 KB heap table), and make
context creation near-instant — measured context RAM is ~700 bytes.

Regenerate the header only if `ECMULT_GEN_PREC_BITS` ever changes (run the vendored
`secp256k1-zkp/src/gen_context.c` with the same config; it self-checks `ECMULT_GEN_PREC_N/G`):

```sh
cd secp256k1-zkp
cc -O1 -I. -Iinclude -I../config -DHAVE_CONFIG_H -o /tmp/gen_context src/gen_context.c
./  # run with CWD = secp256k1-zkp; writes src/ecmult_static_context.h
mv src/ecmult_static_context.h ../generated/ecmult_static_context.h
```

## Using it in an ESP-IDF + MicroPython build

1. Add this repo as a submodule of your firmware project.
2. Initialize the nested submodule: `git submodule update --init --recursive`.
3. Put this repo's directory on `EXTRA_COMPONENT_DIRS` so the `esp-secp256k1` component is
   discovered (it provides `__idf_esp-secp256k1`).
4. Force-include the component so it is compiled (the usermod links it post-hoc, not via the
   IDF requires graph):
   ```cmake
   list(APPEND IDF_COMPONENTS esp-secp256k1)   # in your main component's CMakeLists.txt
   ```
5. Add the MicroPython module to your usermod:
   ```cmake
   include(/path/to/esp-secp256k1/micropython.cmake)   # from your USER_C_MODULES cmake
   ```

On the REPL:

```python
import secp256k1, binascii
sk = b"\x00" * 31 + b"\x01"                       # privkey = 1
pub = secp256k1.ec_pubkey_create(sk)
print(binascii.hexlify(secp256k1.ec_pubkey_serialize(pub, secp256k1.EC_COMPRESSED)))
# -> 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798  (the generator G)
```

## API

The binding mirrors `diybitcoinhardware/secp256k1-embedded`'s contract (what embit is written
against), so it's a drop-in replacement, and adds the functions that helper omits. Notable
behaviours: EC point / signature values are the library's **internal 64-byte** structs
(opaque blobs embit passes around), not serialized forms; `ec_privkey_add` / `ec_pubkey_add`
/ `*_negate` / `combine` / `keypair_create` return **new** bytes, while `ec_*_tweak_add` /
`ec_*_tweak_mul` mutate their first argument **in place** and return `None`. The module owns a
single `SIGN|VERIFY` context, created lazily and randomized from the hardware RNG.

Exported: `context_randomize`; `ec_pubkey_create`, `ec_pubkey_parse`, `ec_pubkey_serialize`,
`ec_seckey_verify`, `ec_privkey_negate`, `ec_pubkey_negate`, `ec_privkey_tweak_add`,
`ec_pubkey_tweak_add`, `ec_privkey_tweak_mul`, `ec_pubkey_tweak_mul`, `ec_privkey_add`,
`ec_pubkey_add`, `ec_pubkey_combine`; `ecdsa_signature_parse_compact` /
`serialize_compact` / `parse_der` / `serialize_der` / `normalize`, `ecdsa_sign`,
`ecdsa_verify`; `ecdh`; `xonly_pubkey_from_pubkey`, `keypair_create`, `schnorrsig_sign`,
`schnorrsig_verify`; `ecdsa_sign_recoverable`, `ecdsa_recover`,
`ecdsa_recoverable_signature_serialize_compact` / `parse_compact` / `convert`; constants
`EC_COMPRESSED`, `EC_UNCOMPRESSED`.

Custom Python nonce / ECDH-hash callbacks are **not** supported on-device; the defaults
(RFC6979 nonce, SHA-256 ECDH hash) are always used, matching embit's default calls.

## License

MIT (see `LICENSE`). The vendored `secp256k1-zkp/` submodule is MIT-licensed upstream (see
`secp256k1-zkp/COPYING`).
