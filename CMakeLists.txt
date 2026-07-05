# ESP-IDF component: native libsecp256k1 for MicroPython.
#
# Wraps ElementsProject/secp256k1-zkp @ d9560e0 (embit 0.8.0's exact pinned
# submodule) as a single translation-unit amalgamation build. The Bitcoin-only
# module set (ECDH / RECOVERY / EXTRAKEYS / SCHNORRSIG) is selected in
# config/libsecp256k1-config.h; zkp/Liquid modules stay one flag-flip away.
#
# The component name is this directory's basename ("esp-secp256k1"), so it links
# as __idf_esp-secp256k1. The MicroPython binding (mpy/modsecp256k1.c) is compiled
# in the usermod target and links this lib — same plain-C-lib split used by cUR
# and camera_scanner (heavy lib out of the usermod QSTR scan; binding sees only
# the public secp256k1.h API added in bindings/micropython.cmake).
idf_component_register(
    SRCS
        "secp256k1-zkp/src/secp256k1.c"
    # Kept private so the public secp256k1 headers do NOT propagate into the
    # firmware-wide QSTR scan. config/ carries libsecp256k1-config.h (pulled in
    # by src/util.h under -DHAVE_CONFIG_H); generated/ carries the precomputed
    # ecmult_static_context.h (included by src/ecmult_gen_impl.h under
    # USE_ECMULT_STATIC_PRECOMPUTATION); the secp256k1-zkp root lets that
    # generated header resolve its `#include "src/group.h"`; src/ and include/
    # cover the amalgamation's own quoted includes.
    PRIV_INCLUDE_DIRS
        "config"
        "generated"
        "secp256k1-zkp"
        "secp256k1-zkp/src"
        "secp256k1-zkp/include"
)

# Amalgamation: src/secp256k1.c #includes every *_impl.h and, via util.h under
# HAVE_CONFIG_H, our libsecp256k1-config.h.
target_compile_definitions(${COMPONENT_LIB} PRIVATE HAVE_CONFIG_H=1)

# Vendored upstream C: the amalgamation legitimately emits unused-function and
# similar warnings. Relax them for this component only; never promote to -Werror.
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wno-unused-function
    -Wno-unused-parameter
    -Wno-nonnull-compare
)
