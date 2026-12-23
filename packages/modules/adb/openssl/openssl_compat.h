/*
 * Copyright (C) 2026 Jeffy Chen <jeffy.chen@rock-chips.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

// Minimal compatibility shim for building adb against OpenSSL instead of
// BoringSSL.  It only provides the small subset of BoringSSL-specific
// helpers used by adb: unique pointers for OpenSSL types, a stack push
// helper, base64 length helpers and BN_bn2le_padded.

#ifndef OPENSSL_API_COMPAT
#define OPENSSL_API_COMPAT 0x10100000L
#endif

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace bssl {

namespace internal {

inline void SslFree(BIO* p) { BIO_free(p); }
inline void SslFree(BIGNUM* p) { BN_free(p); }
inline void SslFree(BN_CTX* p) { BN_CTX_free(p); }
inline void SslFree(EVP_PKEY* p) { EVP_PKEY_free(p); }
inline void SslFree(EVP_PKEY_CTX* p) { EVP_PKEY_CTX_free(p); }
inline void SslFree(RSA* p) { RSA_free(p); }
inline void SslFree(SSL* p) { SSL_free(p); }
inline void SslFree(SSL_CTX* p) { SSL_CTX_free(p); }
// SPAKE2_CTX comes from the vendored BoringSSL spake2 code
#include "../spake2/curve25519_api.h"
inline void SslFree(struct spake2_ctx_st* p) { SPAKE2_CTX_free(p); }
inline void SslFree(X509* p) { X509_free(p); }
inline void SslFree(X509_NAME* p) { X509_NAME_free(p); }
inline void SslFree(X509_EXTENSION* p) { X509_EXTENSION_free(p); }
inline void SslFree(X509_STORE* p) { X509_STORE_free(p); }
inline void SslFree(X509_STORE_CTX* p) { X509_STORE_CTX_free(p); }
inline void SslFree(struct stack_st_X509_NAME* p) { sk_X509_NAME_free(p); }

}  // namespace internal

// Maps BoringSSL's bssl::UniquePtr<T> onto std::unique_ptr with the
// appropriate OpenSSL destructor for the handful of types adb uses.
template <typename T>
class UniquePtr {
  public:
    UniquePtr() = default;
    UniquePtr(std::nullptr_t) {}
    explicit UniquePtr(T* p) : ptr_(p) {}
    UniquePtr(UniquePtr&& other) : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    UniquePtr& operator=(UniquePtr&& other) {
        reset(other.release());
        return *this;
    }
    ~UniquePtr() { internal::SslFree(ptr_); }

    T* get() const { return ptr_; }
    T* release() {
        T* p = ptr_;
        ptr_ = nullptr;
        return p;
    }
    void reset(T* p = nullptr) {
        if (p != ptr_) {
            internal::SslFree(ptr_);
        }
        ptr_ = p;
    }
    T* operator->() const { return ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }
    bool operator==(const T* p) const { return ptr_ == p; }
    bool operator!=(const T* p) const { return ptr_ != p; }

  private:
    T* ptr_ = nullptr;
};

// Pushes |ptr| onto |stack|, taking ownership of |ptr|.
inline bool PushToStack(struct stack_st_X509_NAME* stack, UniquePtr<X509_NAME>&& ptr) {
    return sk_X509_NAME_push(stack, ptr.release()) == 1;
}

}  // namespace bssl

// BoringSSL base64 helpers that OpenSSL does not provide.
inline int EVP_EncodedLength(size_t* out_len, size_t len) {
    if (len + 2 < len) {
        return 0;
    }
    len += 2;
    len /= 3;

    if (((len << 2) >> 2) != len) {
        return 0;
    }
    len <<= 2;

    if (len + 1 < len) {
        return 0;
    }
    len++;

    *out_len = len;
    return 1;
}

inline int EVP_DecodedLength(size_t* out_len, size_t len) {
    if ((len & 3) == 1) {
        return 0;
    }
    *out_len = (len / 4) * 3;
    return 1;
}

// BoringSSL's BN_le2bn: reads a little-endian big number.
inline BIGNUM* BN_le2bn(const uint8_t* in, size_t len, BIGNUM* ret) {
    std::vector<uint8_t> buf(in, in + len);
    std::reverse(buf.begin(), buf.end());
    return BN_bin2bn(buf.data(), static_cast<int>(buf.size()), ret);
}

// BoringSSL's BN_bn2le_padded: writes the big number to |out| in
// little-endian byte order, zero padded to |len| bytes.
inline int BN_bn2le_padded(uint8_t* out, size_t len, const BIGNUM* in) {
    return BN_bn2lebinpad(in, out, static_cast<int>(len)) == static_cast<int>(len);
}
