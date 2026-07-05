// MicroPython binding for native libsecp256k1 (ElementsProject/secp256k1-zkp @ d9560e0).
//
// Provides the top-level `secp256k1` C module that embit imports on MicroPython
// (`from secp256k1 import *`), exporting the un-prefixed wrapper names embit expects.
//
// Contract of record: this is a drop-in for diybitcoinhardware/secp256k1-embedded's
// MicroPython binding (what embit is written against), extended with the functions that
// helper omits but embit / SeedSigner reference: `ecdh` and the full ECDSA recovery set
// (recover + recoverable-signature parse/serialize/convert). Signatures follow the *actual*
// d9560e0 headers (e.g. schnorrsig_sign takes noncefp+ndata; schnorrsig_verify has no
// msglen), NOT the newer API the stale helper assumed.
//
// Mutate-vs-return contract (matches the reference binding exactly, which embit relies on):
//   - ec_privkey_add / ec_pubkey_add / *_negate / combine / keypair_create  -> return NEW bytes
//   - ec_privkey_tweak_add / ec_pubkey_tweak_add / *_tweak_mul              -> mutate arg IN PLACE, return None
//   - xonly_pubkey_from_pubkey -> (xonly_bytes, parity_int);  *_serialize_compact (recoverable) -> (bytes, recid)
//
// The 64-byte "pubkey" / "signature" values passed around are the library's INTERNAL
// secp256k1_pubkey / secp256k1_ecdsa_signature structs (embit treats them as opaque blobs),
// NOT the serialized forms.
//
// Compiled inside the MicroPython usermod (bindings/micropython.cmake); links
// __idf_esp-secp256k1 for the EC math. Context uses static ECMULT tables (see
// config/libsecp256k1-config.h) so context_create is stack-safe on the 16 KB mp_task.

#include <string.h>

#include "py/obj.h"
#include "py/objtuple.h"
#include "py/runtime.h"

#include "secp256k1.h"
#include "secp256k1_ecdh.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_recovery.h"
#include "secp256k1_schnorrsig.h"

// esp_fill_random() for context blinding entropy (hardware RNG).
#include "esp_random.h"

#ifndef MP_ERROR_TEXT
#define MP_ERROR_TEXT(x) (x)
#endif

// ---------------------------------------------------------------------------
// Module-owned SIGN|VERIFY context (lazy, hardware-randomized on first use).
// ---------------------------------------------------------------------------
static secp256k1_context *s_ctx = NULL;

static secp256k1_context *secp_ctx(void) {
    if (s_ctx == NULL) {
        secp256k1_context *ctx =
            secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        if (ctx == NULL) {
            mp_raise_msg(&mp_type_MemoryError,
                         MP_ERROR_TEXT("Failed to create secp256k1 context"));
        }
        // Blind the context against side-channel leakage of the secret key.
        uint8_t seed[32];
        esp_fill_random(seed, sizeof(seed));
        int randomized = secp256k1_context_randomize(ctx, seed);
        (void)randomized;  // only fails on illegal args; non-fatal (context stays valid)
        s_ctx = ctx;
    }
    return s_ctx;
}

// Read a bytes-like arg of an exact expected length; `what` is a wrapped MP_ERROR_TEXT().
static const uint8_t *get_bytes_exact(mp_obj_t obj, size_t expected,
                                      mp_rom_error_text_t what) {
    mp_buffer_info_t bufinfo;
    mp_get_buffer_raise(obj, &bufinfo, MP_BUFFER_READ);
    if (bufinfo.len != expected) {
        mp_raise_ValueError(what);
    }
    return (const uint8_t *)bufinfo.buf;
}

// ============================ context ============================

static mp_obj_t mod_context_randomize(mp_obj_t seed_in) {
    const uint8_t *seed =
        get_bytes_exact(seed_in, 32, MP_ERROR_TEXT("Seed should be 32 bytes long"));
    if (secp256k1_context_randomize(secp_ctx(), seed) == 0) {
        mp_raise_msg(&mp_type_RuntimeError, MP_ERROR_TEXT("Failed to randomize context"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_context_randomize_obj, mod_context_randomize);

// ============================ EC pubkey ============================

// ec_pubkey_create(secret32) -> pubkey64 (internal secp256k1_pubkey)
static mp_obj_t mod_ec_pubkey_create(mp_obj_t secret_in) {
    const uint8_t *secret =
        get_bytes_exact(secret_in, 32, MP_ERROR_TEXT("Private key should be 32 bytes long"));
    secp256k1_pubkey pubkey;
    if (secp256k1_ec_pubkey_create(secp_ctx(), &pubkey, secret) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid private key"));
    }
    return mp_obj_new_bytes(pubkey.data, sizeof(pubkey.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ec_pubkey_create_obj, mod_ec_pubkey_create);

// ec_pubkey_parse(sec33_or_65) -> pubkey64
static mp_obj_t mod_ec_pubkey_parse(mp_obj_t sec_in) {
    mp_buffer_info_t buf;
    mp_get_buffer_raise(sec_in, &buf, MP_BUFFER_READ);
    if (buf.len != 33 && buf.len != 65) {
        mp_raise_ValueError(MP_ERROR_TEXT("Serialized pubkey should be 33 or 65 bytes long"));
    }
    secp256k1_pubkey pubkey;
    if (secp256k1_ec_pubkey_parse(secp_ctx(), &pubkey, buf.buf, buf.len) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to parse public key"));
    }
    return mp_obj_new_bytes(pubkey.data, sizeof(pubkey.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ec_pubkey_parse_obj, mod_ec_pubkey_parse);

// Serialization flags (match embit EC_COMPRESSED / EC_UNCOMPRESSED = SEC library values).
#define SECP_EC_COMPRESSED   (SECP256K1_FLAGS_TYPE_COMPRESSION | SECP256K1_FLAGS_BIT_COMPRESSION)
#define SECP_EC_UNCOMPRESSED (SECP256K1_FLAGS_TYPE_COMPRESSION)

// ec_pubkey_serialize(pubkey64, flag=EC_COMPRESSED) -> sec33_or_65
static mp_obj_t mod_ec_pubkey_serialize(size_t n_args, const mp_obj_t *args) {
    const uint8_t *pub =
        get_bytes_exact(args[0], 64, MP_ERROR_TEXT("Pubkey should be 64 bytes long"));
    unsigned int flag = (n_args > 1) ? (unsigned int)mp_obj_get_int(args[1])
                                     : (unsigned int)SECP_EC_COMPRESSED;
    if (flag != (unsigned int)SECP_EC_COMPRESSED &&
        flag != (unsigned int)SECP_EC_UNCOMPRESSED) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid flag"));
    }
    secp256k1_pubkey pubkey;
    memcpy(pubkey.data, pub, sizeof(pubkey.data));
    size_t outlen = (flag == (unsigned int)SECP_EC_COMPRESSED) ? 33 : 65;
    uint8_t out[65];
    if (secp256k1_ec_pubkey_serialize(secp_ctx(), out, &outlen, &pubkey, flag) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to serialize pubkey"));
    }
    return mp_obj_new_bytes(out, outlen);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_ec_pubkey_serialize_obj, 1, 2,
                                           mod_ec_pubkey_serialize);

// ec_seckey_verify(secret32) -> bool
static mp_obj_t mod_ec_seckey_verify(mp_obj_t secret_in) {
    const uint8_t *secret =
        get_bytes_exact(secret_in, 32, MP_ERROR_TEXT("Secret should be 32 bytes long"));
    return mp_obj_new_bool(secp256k1_ec_seckey_verify(secp_ctx(), secret));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ec_seckey_verify_obj, mod_ec_seckey_verify);

// ec_privkey_negate(secret32) -> secret32 (N - secret)
static mp_obj_t mod_ec_privkey_negate(mp_obj_t secret_in) {
    const uint8_t *secret =
        get_bytes_exact(secret_in, 32, MP_ERROR_TEXT("Private key should be 32 bytes long"));
    uint8_t buf[32];
    memcpy(buf, secret, 32);
    if (secp256k1_ec_privkey_negate(secp_ctx(), buf) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to negate the private key"));
    }
    return mp_obj_new_bytes(buf, 32);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ec_privkey_negate_obj, mod_ec_privkey_negate);

// ec_pubkey_negate(pubkey64) -> pubkey64
static mp_obj_t mod_ec_pubkey_negate(mp_obj_t pub_in) {
    const uint8_t *pub =
        get_bytes_exact(pub_in, 64, MP_ERROR_TEXT("Pubkey should be 64 bytes long"));
    secp256k1_pubkey pubkey;
    memcpy(pubkey.data, pub, 64);
    if (secp256k1_ec_pubkey_negate(secp_ctx(), &pubkey) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to negate the public key"));
    }
    return mp_obj_new_bytes(pubkey.data, 64);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ec_pubkey_negate_obj, mod_ec_pubkey_negate);

// ---- tweak: mutate the first arg IN PLACE, return None (reference contract) ----

// ec_privkey_tweak_add(secret32, tweak32) -> None  (secret += tweak, in place)
static mp_obj_t mod_ec_privkey_tweak_add(mp_obj_t priv_in, mp_obj_t tweak_in) {
    mp_buffer_info_t pb;
    mp_get_buffer_raise(priv_in, &pb, MP_BUFFER_READ);
    if (pb.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Private key should be 32 bytes long"));
    }
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    if (secp256k1_ec_privkey_tweak_add(secp_ctx(), pb.buf, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the private key"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_privkey_tweak_add_obj, mod_ec_privkey_tweak_add);

// ec_pubkey_tweak_add(pubkey64, tweak32) -> None  (pub += tweak*G, in place)
static mp_obj_t mod_ec_pubkey_tweak_add(mp_obj_t pub_in, mp_obj_t tweak_in) {
    mp_buffer_info_t pb;
    mp_get_buffer_raise(pub_in, &pb, MP_BUFFER_READ);
    if (pb.len != 64) {
        mp_raise_ValueError(MP_ERROR_TEXT("Public key should be 64 bytes long"));
    }
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    secp256k1_pubkey pubkey;
    memcpy(pubkey.data, pb.buf, 64);
    if (secp256k1_ec_pubkey_tweak_add(secp_ctx(), &pubkey, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the public key"));
    }
    memcpy(pb.buf, pubkey.data, 64);
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_pubkey_tweak_add_obj, mod_ec_pubkey_tweak_add);

// ec_privkey_tweak_mul(secret32, tweak32) -> None  (secret *= tweak, in place)
static mp_obj_t mod_ec_privkey_tweak_mul(mp_obj_t priv_in, mp_obj_t tweak_in) {
    mp_buffer_info_t pb;
    mp_get_buffer_raise(priv_in, &pb, MP_BUFFER_READ);
    if (pb.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Private key should be 32 bytes long"));
    }
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    if (secp256k1_ec_privkey_tweak_mul(secp_ctx(), pb.buf, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the private key"));
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_privkey_tweak_mul_obj, mod_ec_privkey_tweak_mul);

// ec_pubkey_tweak_mul(pubkey64, tweak32) -> None  (pub *= tweak, in place)
static mp_obj_t mod_ec_pubkey_tweak_mul(mp_obj_t pub_in, mp_obj_t tweak_in) {
    mp_buffer_info_t pb;
    mp_get_buffer_raise(pub_in, &pb, MP_BUFFER_READ);
    if (pb.len != 64) {
        mp_raise_ValueError(MP_ERROR_TEXT("Public key should be 64 bytes long"));
    }
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    secp256k1_pubkey pubkey;
    memcpy(pubkey.data, pb.buf, 64);
    if (secp256k1_ec_pubkey_tweak_mul(secp_ctx(), &pubkey, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the public key"));
    }
    memcpy(pb.buf, pubkey.data, 64);
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_pubkey_tweak_mul_obj, mod_ec_pubkey_tweak_mul);

// ---- add: return a NEW value (reference contract) ----

// ec_privkey_add(secret32, tweak32) -> secret32
static mp_obj_t mod_ec_privkey_add(mp_obj_t priv_in, mp_obj_t tweak_in) {
    const uint8_t *priv =
        get_bytes_exact(priv_in, 32, MP_ERROR_TEXT("Private key should be 32 bytes long"));
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    uint8_t buf[32];
    memcpy(buf, priv, 32);
    if (secp256k1_ec_privkey_tweak_add(secp_ctx(), buf, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the private key"));
    }
    return mp_obj_new_bytes(buf, 32);
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_privkey_add_obj, mod_ec_privkey_add);

// ec_pubkey_add(pubkey64, tweak32) -> pubkey64
static mp_obj_t mod_ec_pubkey_add(mp_obj_t pub_in, mp_obj_t tweak_in) {
    const uint8_t *pub =
        get_bytes_exact(pub_in, 64, MP_ERROR_TEXT("Public key should be 64 bytes long"));
    const uint8_t *tweak =
        get_bytes_exact(tweak_in, 32, MP_ERROR_TEXT("Tweak should be 32 bytes long"));
    secp256k1_pubkey pubkey;
    memcpy(pubkey.data, pub, 64);
    if (secp256k1_ec_pubkey_tweak_add(secp_ctx(), &pubkey, tweak) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to tweak the public key"));
    }
    return mp_obj_new_bytes(pubkey.data, 64);
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ec_pubkey_add_obj, mod_ec_pubkey_add);

// ec_pubkey_combine(*pubkeys64) -> pubkey64  (sum of points)
#define SECP_MAX_COMBINE 20
static mp_obj_t mod_ec_pubkey_combine(size_t n_args, const mp_obj_t *args) {
    if (n_args < 1 || n_args > SECP_MAX_COMBINE) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported number of pubkeys to combine"));
    }
    secp256k1_pubkey pubs[SECP_MAX_COMBINE];
    const secp256k1_pubkey *ptrs[SECP_MAX_COMBINE];
    for (size_t i = 0; i < n_args; i++) {
        const uint8_t *p =
            get_bytes_exact(args[i], 64, MP_ERROR_TEXT("All pubkeys should be 64 bytes long"));
        memcpy(pubs[i].data, p, 64);
        ptrs[i] = &pubs[i];
    }
    secp256k1_pubkey out;
    if (secp256k1_ec_pubkey_combine(secp_ctx(), &out,
                                    (const secp256k1_pubkey *const *)ptrs, n_args) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed combining public keys"));
    }
    return mp_obj_new_bytes(out.data, 64);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR(mod_ec_pubkey_combine_obj, 1, mod_ec_pubkey_combine);

// ============================ ECDSA signatures ============================

// ecdsa_signature_parse_compact(compact64) -> sig64 (internal struct)
static mp_obj_t mod_ecdsa_signature_parse_compact(mp_obj_t in) {
    const uint8_t *c =
        get_bytes_exact(in, 64, MP_ERROR_TEXT("Compact signature should be 64 bytes long"));
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_signature_parse_compact(secp_ctx(), &sig, c) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed parsing compact signature"));
    }
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_signature_parse_compact_obj,
                                 mod_ecdsa_signature_parse_compact);

// ecdsa_signature_serialize_compact(sig64) -> compact64
static mp_obj_t mod_ecdsa_signature_serialize_compact(mp_obj_t in) {
    const uint8_t *s =
        get_bytes_exact(in, 64, MP_ERROR_TEXT("Signature should be 64 bytes long"));
    secp256k1_ecdsa_signature sig;
    memcpy(sig.data, s, 64);
    uint8_t out[64];
    secp256k1_ecdsa_signature_serialize_compact(secp_ctx(), out, &sig);
    return mp_obj_new_bytes(out, 64);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_signature_serialize_compact_obj,
                                 mod_ecdsa_signature_serialize_compact);

// ecdsa_signature_parse_der(der) -> sig64
static mp_obj_t mod_ecdsa_signature_parse_der(mp_obj_t in) {
    mp_buffer_info_t buf;
    mp_get_buffer_raise(in, &buf, MP_BUFFER_READ);
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_signature_parse_der(secp_ctx(), &sig, buf.buf, buf.len) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed parsing der signature"));
    }
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_signature_parse_der_obj,
                                 mod_ecdsa_signature_parse_der);

// ecdsa_signature_serialize_der(sig64) -> der
static mp_obj_t mod_ecdsa_signature_serialize_der(mp_obj_t in) {
    const uint8_t *s =
        get_bytes_exact(in, 64, MP_ERROR_TEXT("Signature should be 64 bytes long"));
    secp256k1_ecdsa_signature sig;
    memcpy(sig.data, s, 64);
    uint8_t out[74];  // max DER for secp256k1 is 72
    size_t outlen = sizeof(out);
    if (secp256k1_ecdsa_signature_serialize_der(secp_ctx(), out, &outlen, &sig) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed serializing der signature"));
    }
    return mp_obj_new_bytes(out, outlen);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_signature_serialize_der_obj,
                                 mod_ecdsa_signature_serialize_der);

// ecdsa_signature_normalize(sig64) -> sig64 (low-S)
static mp_obj_t mod_ecdsa_signature_normalize(mp_obj_t in) {
    const uint8_t *s =
        get_bytes_exact(in, 64, MP_ERROR_TEXT("Signature should be 64 bytes long"));
    secp256k1_ecdsa_signature sigin, sigout;
    memcpy(sigin.data, s, 64);
    secp256k1_ecdsa_signature_normalize(secp_ctx(), &sigout, &sigin);
    return mp_obj_new_bytes(sigout.data, sizeof(sigout.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_signature_normalize_obj,
                                 mod_ecdsa_signature_normalize);

// ecdsa_sign(msg32, secret32, nonce_function=None, extra_data=None) -> sig64
// Custom Python nonce functions are not supported on-device; the default RFC6979
// nonce is always used (ndata = extra_data if given), matching embit's default calls.
static mp_obj_t mod_ecdsa_sign(size_t n_args, const mp_obj_t *args) {
    const uint8_t *msg =
        get_bytes_exact(args[0], 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    const uint8_t *sec =
        get_bytes_exact(args[1], 32, MP_ERROR_TEXT("Secret key should be 32 bytes long"));
    const uint8_t *ndata = NULL;
    if (n_args > 3 && args[3] != mp_const_none) {
        ndata = get_bytes_exact(args[3], 32, MP_ERROR_TEXT("Extra data should be 32 bytes long"));
    }
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_sign(secp_ctx(), &sig, msg, sec, NULL, ndata) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to sign"));
    }
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_ecdsa_sign_obj, 2, 4, mod_ecdsa_sign);

// ecdsa_verify(sig64, msg32, pubkey64) -> bool
static mp_obj_t mod_ecdsa_verify(mp_obj_t sig_in, mp_obj_t msg_in, mp_obj_t pub_in) {
    const uint8_t *s =
        get_bytes_exact(sig_in, 64, MP_ERROR_TEXT("Signature should be 64 bytes long"));
    const uint8_t *msg =
        get_bytes_exact(msg_in, 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    const uint8_t *p =
        get_bytes_exact(pub_in, 64, MP_ERROR_TEXT("Public key should be 64 bytes long"));
    secp256k1_ecdsa_signature sig;
    memcpy(sig.data, s, 64);
    secp256k1_pubkey pub;
    memcpy(pub.data, p, 64);
    return mp_obj_new_bool(secp256k1_ecdsa_verify(secp_ctx(), &sig, msg, &pub));
}
static MP_DEFINE_CONST_FUN_OBJ_3(mod_ecdsa_verify_obj, mod_ecdsa_verify);

// ============================ ECDH ============================

// ecdh(pubkey64, scalar32, hashfn=None, data=None) -> secret32
// Default hash (SHA256 of the compressed point) is always used; custom Python hash
// callbacks are not supported on-device (embit passes the default).
static mp_obj_t mod_ecdh(size_t n_args, const mp_obj_t *args) {
    const uint8_t *p =
        get_bytes_exact(args[0], 64, MP_ERROR_TEXT("Pubkey should be 64 bytes long"));
    const uint8_t *scalar =
        get_bytes_exact(args[1], 32, MP_ERROR_TEXT("Scalar should be 32 bytes long"));
    secp256k1_pubkey pub;
    memcpy(pub.data, p, 64);
    uint8_t out[32];
    if (secp256k1_ecdh(secp_ctx(), out, &pub, scalar, NULL, NULL) != 1) {
        mp_raise_msg(&mp_type_RuntimeError, MP_ERROR_TEXT("Failed to compute the shared secret"));
    }
    return mp_obj_new_bytes(out, 32);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_ecdh_obj, 2, 4, mod_ecdh);

// ============================ schnorr / extrakeys ============================

// xonly_pubkey_from_pubkey(pubkey64) -> (xonly64, parity_int)
static mp_obj_t mod_xonly_pubkey_from_pubkey(mp_obj_t pub_in) {
    const uint8_t *p =
        get_bytes_exact(pub_in, 64, MP_ERROR_TEXT("Public key should be 64 bytes long"));
    secp256k1_pubkey pub;
    memcpy(pub.data, p, 64);
    secp256k1_xonly_pubkey xonly;
    int parity = 0;
    if (secp256k1_xonly_pubkey_from_pubkey(secp_ctx(), &xonly, &parity, &pub) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to convert the public key"));
    }
    mp_obj_t items[2] = {
        mp_obj_new_bytes(xonly.data, sizeof(xonly.data)),
        mp_obj_new_int(parity),
    };
    return mp_obj_new_tuple(2, items);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_xonly_pubkey_from_pubkey_obj,
                                 mod_xonly_pubkey_from_pubkey);

// keypair_create(secret32) -> keypair96
static mp_obj_t mod_keypair_create(mp_obj_t secret_in) {
    const uint8_t *sec =
        get_bytes_exact(secret_in, 32, MP_ERROR_TEXT("Secret should be 32 bytes long"));
    secp256k1_keypair kp;
    if (secp256k1_keypair_create(secp_ctx(), &kp, sec) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to create keypair"));
    }
    return mp_obj_new_bytes(kp.data, sizeof(kp.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_keypair_create_obj, mod_keypair_create);

// schnorrsig_sign(msg32, keypair_or_secret, nonce_function=None, extra_data=None) -> sig64
// keypair arg may be a 96-byte keypair or a 32-byte secret. extra_data is the 32-byte
// aux_rand (passed as ndata). Default (hardened rfc6979) nonce is always used.
static mp_obj_t mod_schnorrsig_sign(size_t n_args, const mp_obj_t *args) {
    const uint8_t *msg =
        get_bytes_exact(args[0], 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    mp_buffer_info_t kpbuf;
    mp_get_buffer_raise(args[1], &kpbuf, MP_BUFFER_READ);
    secp256k1_keypair kp;
    if (kpbuf.len == 96) {
        memcpy(kp.data, kpbuf.buf, 96);
    } else if (kpbuf.len == 32) {
        if (secp256k1_keypair_create(secp_ctx(), &kp, kpbuf.buf) == 0) {
            mp_raise_ValueError(MP_ERROR_TEXT("Failed to create keypair"));
        }
    } else {
        mp_raise_ValueError(MP_ERROR_TEXT("Keypair should be 96 bytes (or a 32-byte secret)"));
    }
    const uint8_t *aux = NULL;
    if (n_args > 3 && args[3] != mp_const_none) {
        aux = get_bytes_exact(args[3], 32, MP_ERROR_TEXT("Extra data should be 32 bytes long"));
    }
    uint8_t sig[64];
    if (secp256k1_schnorrsig_sign(secp_ctx(), sig, msg, &kp, NULL, (void *)aux) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to sign"));
    }
    return mp_obj_new_bytes(sig, 64);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_schnorrsig_sign_obj, 2, 4, mod_schnorrsig_sign);

// schnorrsig_verify(sig64, msg32, xonly_pubkey64) -> bool
static mp_obj_t mod_schnorrsig_verify(mp_obj_t sig_in, mp_obj_t msg_in, mp_obj_t pub_in) {
    const uint8_t *s =
        get_bytes_exact(sig_in, 64, MP_ERROR_TEXT("Signature should be 64 bytes long"));
    const uint8_t *msg =
        get_bytes_exact(msg_in, 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    const uint8_t *p =
        get_bytes_exact(pub_in, 64, MP_ERROR_TEXT("Public key should be 64 bytes long"));
    secp256k1_xonly_pubkey pub;
    memcpy(pub.data, p, 64);
    return mp_obj_new_bool(secp256k1_schnorrsig_verify(secp_ctx(), s, msg, &pub));
}
static MP_DEFINE_CONST_FUN_OBJ_3(mod_schnorrsig_verify_obj, mod_schnorrsig_verify);

// ============================ ECDSA recovery ============================

// ecdsa_sign_recoverable(msg32, secret32) -> sig65 (internal recoverable struct)
static mp_obj_t mod_ecdsa_sign_recoverable(mp_obj_t msg_in, mp_obj_t sec_in) {
    const uint8_t *msg =
        get_bytes_exact(msg_in, 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    const uint8_t *sec =
        get_bytes_exact(sec_in, 32, MP_ERROR_TEXT("Secret key should be 32 bytes long"));
    secp256k1_ecdsa_recoverable_signature sig;
    if (secp256k1_ecdsa_sign_recoverable(secp_ctx(), &sig, msg, sec, NULL, NULL) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to sign"));
    }
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ecdsa_sign_recoverable_obj, mod_ecdsa_sign_recoverable);

// ecdsa_recoverable_signature_serialize_compact(sig65) -> (compact64, recid_int)
static mp_obj_t mod_ecdsa_recoverable_signature_serialize_compact(mp_obj_t in) {
    const uint8_t *s =
        get_bytes_exact(in, 65, MP_ERROR_TEXT("Recoverable signature should be 65 bytes long"));
    secp256k1_ecdsa_recoverable_signature sig;
    memcpy(sig.data, s, 65);
    uint8_t out[64];
    int recid = 0;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(secp_ctx(), out, &recid, &sig);
    mp_obj_t items[2] = { mp_obj_new_bytes(out, 64), mp_obj_new_int(recid) };
    return mp_obj_new_tuple(2, items);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_recoverable_signature_serialize_compact_obj,
                                 mod_ecdsa_recoverable_signature_serialize_compact);

// ecdsa_recoverable_signature_parse_compact(compact64, recid_int) -> sig65
static mp_obj_t mod_ecdsa_recoverable_signature_parse_compact(mp_obj_t compact_in,
                                                              mp_obj_t recid_in) {
    const uint8_t *c =
        get_bytes_exact(compact_in, 64, MP_ERROR_TEXT("Compact signature should be 64 bytes long"));
    int recid = mp_obj_get_int(recid_in);
    secp256k1_ecdsa_recoverable_signature sig;
    if (secp256k1_ecdsa_recoverable_signature_parse_compact(secp_ctx(), &sig, c, recid) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed parsing recoverable signature"));
    }
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ecdsa_recoverable_signature_parse_compact_obj,
                                 mod_ecdsa_recoverable_signature_parse_compact);

// ecdsa_recoverable_signature_convert(sig65) -> sig64
static mp_obj_t mod_ecdsa_recoverable_signature_convert(mp_obj_t in) {
    const uint8_t *s =
        get_bytes_exact(in, 65, MP_ERROR_TEXT("Recoverable signature should be 65 bytes long"));
    secp256k1_ecdsa_recoverable_signature rsig;
    memcpy(rsig.data, s, 65);
    secp256k1_ecdsa_signature sig;
    secp256k1_ecdsa_recoverable_signature_convert(secp_ctx(), &sig, &rsig);
    return mp_obj_new_bytes(sig.data, sizeof(sig.data));
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_ecdsa_recoverable_signature_convert_obj,
                                 mod_ecdsa_recoverable_signature_convert);

// ecdsa_recover(sig65, msghash32) -> pubkey64
static mp_obj_t mod_ecdsa_recover(mp_obj_t sig_in, mp_obj_t msg_in) {
    const uint8_t *s =
        get_bytes_exact(sig_in, 65, MP_ERROR_TEXT("Recoverable signature should be 65 bytes long"));
    const uint8_t *msg =
        get_bytes_exact(msg_in, 32, MP_ERROR_TEXT("Message should be 32 bytes long"));
    secp256k1_ecdsa_recoverable_signature rsig;
    memcpy(rsig.data, s, 65);
    secp256k1_pubkey pub;
    if (secp256k1_ecdsa_recover(secp_ctx(), &pub, &rsig, msg) == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Failed to recover public key"));
    }
    return mp_obj_new_bytes(pub.data, sizeof(pub.data));
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ecdsa_recover_obj, mod_ecdsa_recover);

// ============================ module ============================

static const mp_rom_map_elem_t secp256k1_globals_table[] = {
    {MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_secp256k1)},
    {MP_ROM_QSTR(MP_QSTR_context_randomize), MP_ROM_PTR(&mod_context_randomize_obj)},
    // EC keys
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_create), MP_ROM_PTR(&mod_ec_pubkey_create_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_parse), MP_ROM_PTR(&mod_ec_pubkey_parse_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_serialize), MP_ROM_PTR(&mod_ec_pubkey_serialize_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_seckey_verify), MP_ROM_PTR(&mod_ec_seckey_verify_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_privkey_negate), MP_ROM_PTR(&mod_ec_privkey_negate_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_negate), MP_ROM_PTR(&mod_ec_pubkey_negate_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_privkey_tweak_add), MP_ROM_PTR(&mod_ec_privkey_tweak_add_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_tweak_add), MP_ROM_PTR(&mod_ec_pubkey_tweak_add_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_privkey_tweak_mul), MP_ROM_PTR(&mod_ec_privkey_tweak_mul_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_tweak_mul), MP_ROM_PTR(&mod_ec_pubkey_tweak_mul_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_privkey_add), MP_ROM_PTR(&mod_ec_privkey_add_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_add), MP_ROM_PTR(&mod_ec_pubkey_add_obj)},
    {MP_ROM_QSTR(MP_QSTR_ec_pubkey_combine), MP_ROM_PTR(&mod_ec_pubkey_combine_obj)},
    // ECDSA
    {MP_ROM_QSTR(MP_QSTR_ecdsa_signature_parse_compact), MP_ROM_PTR(&mod_ecdsa_signature_parse_compact_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_signature_serialize_compact), MP_ROM_PTR(&mod_ecdsa_signature_serialize_compact_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_signature_parse_der), MP_ROM_PTR(&mod_ecdsa_signature_parse_der_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_signature_serialize_der), MP_ROM_PTR(&mod_ecdsa_signature_serialize_der_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_signature_normalize), MP_ROM_PTR(&mod_ecdsa_signature_normalize_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_sign), MP_ROM_PTR(&mod_ecdsa_sign_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_verify), MP_ROM_PTR(&mod_ecdsa_verify_obj)},
    // ECDH
    {MP_ROM_QSTR(MP_QSTR_ecdh), MP_ROM_PTR(&mod_ecdh_obj)},
    // schnorr / extrakeys
    {MP_ROM_QSTR(MP_QSTR_xonly_pubkey_from_pubkey), MP_ROM_PTR(&mod_xonly_pubkey_from_pubkey_obj)},
    {MP_ROM_QSTR(MP_QSTR_keypair_create), MP_ROM_PTR(&mod_keypair_create_obj)},
    {MP_ROM_QSTR(MP_QSTR_schnorrsig_sign), MP_ROM_PTR(&mod_schnorrsig_sign_obj)},
    {MP_ROM_QSTR(MP_QSTR_schnorrsig_verify), MP_ROM_PTR(&mod_schnorrsig_verify_obj)},
    // recovery
    {MP_ROM_QSTR(MP_QSTR_ecdsa_sign_recoverable), MP_ROM_PTR(&mod_ecdsa_sign_recoverable_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_recoverable_signature_serialize_compact), MP_ROM_PTR(&mod_ecdsa_recoverable_signature_serialize_compact_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_recoverable_signature_parse_compact), MP_ROM_PTR(&mod_ecdsa_recoverable_signature_parse_compact_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_recoverable_signature_convert), MP_ROM_PTR(&mod_ecdsa_recoverable_signature_convert_obj)},
    {MP_ROM_QSTR(MP_QSTR_ecdsa_recover), MP_ROM_PTR(&mod_ecdsa_recover_obj)},
    // nonce function names embit imports (default RFC6979 nonce is always used on-device)
    {MP_ROM_QSTR(MP_QSTR_nonce_function_default), MP_ROM_NONE},
    {MP_ROM_QSTR(MP_QSTR_nonce_function_rfc6979), MP_ROM_NONE},
    // constants
    {MP_ROM_QSTR(MP_QSTR_EC_COMPRESSED), MP_ROM_INT(SECP_EC_COMPRESSED)},
    {MP_ROM_QSTR(MP_QSTR_EC_UNCOMPRESSED), MP_ROM_INT(SECP_EC_UNCOMPRESSED)},
};
static MP_DEFINE_CONST_DICT(secp256k1_globals, secp256k1_globals_table);

const mp_obj_module_t secp256k1_user_cmodule = {
    .base = {&mp_type_module},
    .globals = (mp_obj_dict_t *)&secp256k1_globals,
};

MP_REGISTER_MODULE(MP_QSTR_secp256k1, secp256k1_user_cmodule);
