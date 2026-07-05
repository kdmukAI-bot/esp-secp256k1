# esp-secp256k1 — MicroPython usermod fragment.
#
# Adds the top-level `secp256k1` C module (the module embit imports on MicroPython
# via `from secp256k1 import *`) to a consumer's usermod.
#
# Usage from your USER_C_MODULES cmake:
#     include(/path/to/esp-secp256k1/micropython.cmake)
#
# Consumer build requirements:
#   * Put this repo's directory on EXTRA_COMPONENT_DIRS so the `esp-secp256k1`
#     ESP-IDF component is discovered (it provides __idf_esp-secp256k1 with the EC
#     math + the compile-time ECMULT tables).
#   * Because the usermod links the component post-hoc (not via the IDF `REQUIRES`
#     graph), force-include it so it is compiled, e.g. in your main component's
#     CMakeLists.txt:
#         list(APPEND IDF_COMPONENTS esp-secp256k1)

add_library(usermod_esp_secp256k1 INTERFACE)

target_sources(usermod_esp_secp256k1 INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/mpy/modsecp256k1.c
)

# Only the public secp256k1 API header is exposed to the usermod (modsecp256k1.c
# does `#include "secp256k1.h"`). The amalgamation's internal headers stay private
# to the component so they never enter MicroPython's QSTR scan.
target_include_directories(usermod_esp_secp256k1 INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/secp256k1-zkp/include
)

target_link_libraries(usermod_esp_secp256k1 INTERFACE __idf_esp-secp256k1)
target_link_libraries(usermod INTERFACE usermod_esp_secp256k1)
