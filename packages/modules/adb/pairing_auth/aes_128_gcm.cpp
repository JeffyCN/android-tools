/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include "adb/pairing/aes_128_gcm.h"

#include <android-base/endian.h>
#include <android-base/logging.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <string.h>

namespace adb {
namespace pairing {

namespace {
// Size of AES-128-GCM key, in bytes
static constexpr size_t kHkdfKeyLength = 16;
// AES-GCM nonce and tag sizes used by the pairing protocol.  BoringSSL's
// EVP_aead_aes_128_gcm() uses 12 byte nonces and a 16 byte tag.
static constexpr size_t kNonceLength = 12;
static constexpr size_t kTagLength = 16;

// HKDF-SHA256 derivation of the AES-128-GCM session key, matching
// BoringSSL's one-shot HKDF() API.
bool HkdfSha256(uint8_t* out_key, size_t out_len, const uint8_t* secret, size_t secret_len,
                const uint8_t* salt, size_t salt_len, const uint8_t* info, size_t info_len) {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (pctx == nullptr) {
        return false;
    }

    if (salt == nullptr) {
        // Match BoringSSL's HKDF(): a NULL salt is a zero length salt.
        static const uint8_t kEmptySalt[] = "";
        salt = kEmptySalt;
    }
    bool ok = EVP_PKEY_derive_init(pctx) > 0 && EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, static_cast<int>(salt_len)) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_key(pctx, secret, static_cast<int>(secret_len)) > 0 &&
              EVP_PKEY_CTX_add1_hkdf_info(pctx, info, static_cast<int>(info_len)) > 0;
    size_t len = out_len;
    ok = ok && EVP_PKEY_derive(pctx, out_key, &len) > 0 && len == out_len;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool InitCipher(EVP_CIPHER_CTX* ctx, const uint8_t* key, const uint8_t* nonce, bool encrypt) {
    if (EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr,
                          encrypt ? 1 : 0) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, kNonceLength, nullptr) != 1) {
        return false;
    }
    return EVP_CipherInit_ex(ctx, nullptr, nullptr, key, nonce, encrypt ? 1 : 0) == 1;
}

bool SetTag(EVP_CIPHER_CTX* ctx, const uint8_t* tag) {
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, kTagLength,
                               const_cast<uint8_t*>(tag)) == 1;
}

bool GetTag(EVP_CIPHER_CTX* ctx, uint8_t* tag) {
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, kTagLength, tag) == 1;
}

}  // namespace

Aes128Gcm::Aes128Gcm(const uint8_t* key_material, size_t key_material_len) {
    CHECK(key_material);
    CHECK_NE(key_material_len, 0ul);

    static_assert(sizeof(session_key_) == kHkdfKeyLength);
    uint8_t info[] = "adb pairing_auth aes-128-gcm key";
    CHECK(HkdfSha256(session_key_, sizeof(session_key_), key_material, key_material_len, nullptr,
                     0, info, sizeof(info) - 1));

    context_.reset(EVP_CIPHER_CTX_new());
    CHECK(context_);
}

std::optional<size_t> Aes128Gcm::Encrypt(const uint8_t* in, size_t in_len, uint8_t* out,
                                         size_t out_len) {
    if (out_len < in_len + kTagLength) {
        LOG(ERROR) << "Insufficient room for encryption (in_len=" << in_len
                   << ", out_len=" << out_len << ", needed=" << EncryptedSize(in_len) << ")";
        return std::nullopt;
    }

    uint8_t nonce[kNonceLength] = {0};
    memcpy(nonce, &enc_sequence_, sizeof(enc_sequence_));
    if (!InitCipher(context_.get(), session_key_, nonce, true)) {
        LOG(ERROR) << "Failed to initialize cipher for encryption";
        return std::nullopt;
    }

    int written = 0;
    if (EVP_EncryptUpdate(context_.get(), out, &written, in, static_cast<int>(in_len)) != 1) {
        LOG(ERROR) << "Failed to encrypt (in_len=" << in_len << ")";
        return std::nullopt;
    }
    size_t total = written;

    if (EVP_EncryptFinal_ex(context_.get(), out + total, &written) != 1) {
        LOG(ERROR) << "Failed to finalize encryption";
        return std::nullopt;
    }
    total += written;
    CHECK_EQ(total, in_len);

    // Append the authentication tag to the ciphertext, like
    // EVP_AEAD_CTX_seal() does.
    if (!GetTag(context_.get(), out + total)) {
        LOG(ERROR) << "Failed to get tag";
        return std::nullopt;
    }
    total += kTagLength;

    ++enc_sequence_;
    return total;
}

std::optional<size_t> Aes128Gcm::Decrypt(const uint8_t* in, size_t in_len, uint8_t* out,
                                         size_t out_len) {
    if (in_len < kTagLength) {
        LOG(ERROR) << "Payload too small to decrypt (in_len=" << in_len << ")";
        return std::nullopt;
    }
    size_t cipher_len = in_len - kTagLength;
    if (out_len < cipher_len) {
        LOG(ERROR) << "Insufficient room for decryption (in_len=" << in_len
                   << ", out_len=" << out_len << ")";
        return std::nullopt;
    }

    uint8_t nonce[kNonceLength] = {0};
    memcpy(nonce, &dec_sequence_, sizeof(dec_sequence_));
    if (!InitCipher(context_.get(), session_key_, nonce, false)) {
        LOG(ERROR) << "Failed to initialize cipher for decryption";
        return std::nullopt;
    }

    // The tag trails the ciphertext, matching EVP_AEAD_CTX_open().
    if (!SetTag(context_.get(), in + cipher_len)) {
        LOG(ERROR) << "Failed to set tag";
        return std::nullopt;
    }

    int written = 0;
    if (EVP_DecryptUpdate(context_.get(), out, &written, in,
                          static_cast<int>(cipher_len)) != 1) {
        LOG(ERROR) << "Failed to decrypt (in_len=" << in_len
                   << ", out_len_needed=" << DecryptedSize(in_len) << ")";
        return std::nullopt;
    }
    size_t total = written;

    if (EVP_DecryptFinal_ex(context_.get(), out + total, &written) != 1) {
        LOG(ERROR) << "Failed to finalize decryption";
        return std::nullopt;
    }
    total += written;

    ++dec_sequence_;
    return total;
}

size_t Aes128Gcm::EncryptedSize(size_t size) {
    // GCM appends the authentication tag to the ciphertext
    return size + kTagLength;
}

size_t Aes128Gcm::DecryptedSize(size_t size) {
    // https://commondatastorage.googleapis.com/chromium-boringssl-docs/aead.h.html#EVP_AEAD_CTX_open
    return size;
}

}  // namespace pairing
}  // namespace adb
