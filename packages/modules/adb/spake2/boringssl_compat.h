/*
 * Minimal compatibility headers for the BoringSSL curve25519/spake2 code
 * vendored into this directory.  Maps the few BoringSSL internal helpers
 * and types used by that code onto plain C / OpenSSL.
 */

#pragma once

#include <openssl/sha.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RAND_bytes as declared by <openssl/rand.h>, declared here to avoid
 * pulling in the full OpenSSL header stack. */
int RAND_bytes(unsigned char *buf, int num);

/* Undo the OpenSSL macro wrappers so the plain helpers below are usable. */
#ifdef OPENSSL_malloc
#undef OPENSSL_malloc
#endif
#ifdef OPENSSL_free
#undef OPENSSL_free
#endif
#ifdef OPENSSL_memcpy
#undef OPENSSL_memcpy
#endif
#ifdef OPENSSL_memmove
#undef OPENSSL_memmove
#endif
#ifdef OPENSSL_memset
#undef OPENSSL_memset
#endif

typedef uint64_t crypto_word_t;
#define UINT64_PAIR(x, y) ((uint64_t)(x)), ((uint64_t)(y))

#define OPENSSL_ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

static inline void *OPENSSL_malloc(size_t size) { return malloc(size); }
static inline void OPENSSL_free(void *p) { free(p); }
static inline void *OPENSSL_memcpy(void *dst, const void *src, size_t n) {
    return memcpy(dst, src, n);
}
static inline void *OPENSSL_memmove(void *dst, const void *src, size_t n) {
    return memmove(dst, src, n);
}
static inline void *OPENSSL_memset(void *dst, int c, size_t n) {
    return memset(dst, c, n);
}

/* The BoringSSL big number helpers are only needed by the vendored C
 * sources; skip them when the full OpenSSL headers are in use. */
#if !defined(HEADER_BN_H)
typedef uint64_t BN_ULONG;

#if defined(OPENSSL_64_BIT)
#define BN_ULLONG uint64_t
#define BN_BITS2 64
#define TOBN(hi, lo) ((BN_ULONG)(hi) << 32 | (lo))
#elif defined(OPENSSL_32_BIT)
#define BN_ULLONG uint64_t
#define BN_BITS2 32
#define TOBN(hi, lo) (lo), (hi)
#endif

static inline crypto_word_t constant_time_msb_w(crypto_word_t a) {
    return 0 - (a >> (sizeof(a) * 8 - 1));
}
static inline crypto_word_t constant_time_is_zero_w(crypto_word_t a) {
    return constant_time_msb_w(~a & (a - 1));
}
static inline crypto_word_t constant_time_eq_w(crypto_word_t a, crypto_word_t b) {
    return constant_time_is_zero_w(a ^ b);
}

#ifdef HEADER_CRYPTO_H
#define CRYPTO_memcmp_DEFINED_BY_OPENSSL
#else
/* CRYPTO_memcmp returns zero iff the |len| bytes at |a| and |b| are equal. */
static inline int CRYPTO_memcmp(const void *a, const void *b, size_t len) {
    const unsigned char *va = a, *vb = b;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= va[i] ^ vb[i];
    }
    return (int)diff;
}
#endif

/* bn_add_words adds |ap| to |bp| and places the result in |rp|, each of
 * which holds |num| words.  Returns the carry word. */
static inline BN_ULONG bn_add_words(BN_ULONG *rp, const BN_ULONG *ap,
                                    const BN_ULONG *bp, int num) {
    crypto_word_t carry = 0;
    for (int i = 0; i < num; i++) {
        crypto_word_t t = (crypto_word_t)ap[i] + (crypto_word_t)bp[i];
        crypto_word_t w = t + carry;
        carry = (t != w) | (t < (crypto_word_t)ap[i]);
        rp[i] = (BN_ULONG)w;
    }
    return (BN_ULONG)carry;
}

/* bn_select_words sets |r| to |a| if |mask| is all ones or |b| if |mask|
 * is all zeros. */
static inline void bn_select_words(BN_ULONG *r, BN_ULONG mask,
                                   const BN_ULONG *a, const BN_ULONG *b,
                                   size_t num) {
    for (size_t i = 0; i < num; i++) {
        r[i] = (a[i] & mask) | (b[i] & ~mask);
    }
}
#endif /* !HEADER_BN_H */

/* Minimal CBS with only what spake25519.c uses. */
typedef struct cbs_st {
    const uint8_t *data;
    size_t len;
} CBS;

static inline void CBS_init(CBS *cbs, const uint8_t *data, size_t len) {
    cbs->data = data;
    cbs->len = len;
}

/* CBS_stow copies |cbs| into a freshly allocated buffer stored in
 * |*out_ptr|; the length is stored in |*out_len|. */
static inline int CBS_stow(const CBS *cbs, uint8_t **out_ptr, size_t *out_len) {
    if (cbs->len == 0) {
        *out_ptr = NULL;
        *out_len = 0;
        return 1;
    }
    uint8_t *buf = (uint8_t *)malloc(cbs->len);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, cbs->data, cbs->len);
    *out_ptr = buf;
    *out_len = cbs->len;
    return 1;
}

#ifdef __cplusplus
}
#endif
