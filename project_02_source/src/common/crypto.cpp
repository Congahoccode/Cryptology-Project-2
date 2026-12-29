#include "common/crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <climits>
#include <memory>

namespace sn::crypto {

namespace {

[[noreturn]] void fail(const char* what) {
    unsigned long e = ERR_get_error();
    char buf[256] = {0};
    if (e != 0) ERR_error_string_n(e, buf, sizeof buf);
    ERR_clear_error();
    throw CryptoError(std::string(what) + (e ? std::string(": ") + buf : std::string()));
}

struct CipherCtxFree { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };
struct KdfCtxFree { void operator()(EVP_KDF_CTX* p) const { EVP_KDF_CTX_free(p); } };
struct PkeyFree { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct PkeyCtxFree { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree>;
using KdfCtx = std::unique_ptr<EVP_KDF_CTX, KdfCtxFree>;
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree>;

KdfCtx new_kdf(const char* name) {
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, name, nullptr);
    if (!kdf) fail("EVP_KDF_fetch");
    KdfCtx ctx(EVP_KDF_CTX_new(kdf));
    EVP_KDF_free(kdf);
    if (!ctx) fail("EVP_KDF_CTX_new");
    return ctx;
}

int checked_int(size_t n) {
    if (n > static_cast<size_t>(INT_MAX)) throw CryptoError("input too large");
    return static_cast<int>(n);
}

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const char kB64Url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string b64_enc_impl(const Bytes& d, bool url) {
    const char* t = url ? kB64Url : kB64;
    const size_t n = d.size();
    std::string out;
    out.reserve((n + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t(d[i]) << 16) | (uint32_t(d[i + 1]) << 8) | d[i + 2];
        out += t[(v >> 18) & 63];
        out += t[(v >> 12) & 63];
        out += t[(v >> 6) & 63];
        out += t[v & 63];
    }
    if (i < n) {
        const bool two = (i + 1 < n);
        uint32_t v = uint32_t(d[i]) << 16;
        if (two) v |= uint32_t(d[i + 1]) << 8;
        out += t[(v >> 18) & 63];
        out += t[(v >> 12) & 63];
        if (two) out += t[(v >> 6) & 63];
        if (!url) out.append(two ? 1 : 2, '=');
    }
    return out;
}

int b64_val(char c, bool url) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (!url && c == '+') return 62;
    if (!url && c == '/') return 63;
    if (url && c == '-') return 62;
    if (url && c == '_') return 63;
    return -1;
}

Bytes b64_dec_impl(std::string_view s, bool url) {
    while (!s.empty() && s.back() == '=') s.remove_suffix(1);
    if (s.size() % 4 == 1) throw CryptoError("invalid base64 length");
    Bytes out;
    out.reserve(s.size() * 3 / 4);
    uint32_t buf = 0;
    int bits = 0;
    for (char c : s) {
        int v = b64_val(c, url);
        if (v < 0) throw CryptoError("invalid base64 character");
        buf = ((buf << 6) | uint32_t(v)) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t((buf >> bits) & 0xFF));
        }
    }
    return out;
}

}  // namespace

// ---------------------------------------------------------------------------
Bytes random_bytes(size_t n) {
    Bytes b(n);
    if (n > 0 && RAND_bytes(b.data(), checked_int(n)) != 1) fail("RAND_bytes");
    return b;
}

void secure_zero(Bytes& b) {
    if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
}

void secure_zero(std::string& s) {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
}

bool ct_equal(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string b64_encode(const Bytes& d) { return b64_enc_impl(d, false); }
Bytes b64_decode(std::string_view s) { return b64_dec_impl(s, false); }
std::string b64url_encode(const Bytes& d) { return b64_enc_impl(d, true); }
Bytes b64url_decode(std::string_view s) { return b64_dec_impl(s, true); }

std::string hex_encode(const Bytes& d) {
    static const char h[] = "0123456789abcdef";
    std::string out;
    out.reserve(d.size() * 2);
    for (uint8_t c : d) {
        out += h[c >> 4];
        out += h[c & 15];
    }
    return out;
}

Bytes to_bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

// ---------------------------------------------------------------------------
Bytes sha256(const Bytes& data) {
    Bytes md(32);
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), md.data(), &len, EVP_sha256(), nullptr) != 1)
        fail("EVP_Digest");
    return md;
}

Bytes hmac_sha256(const Bytes& key, std::string_view data) {
    Bytes out(32);
    size_t len = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(),
                   reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                   out.data(), out.size(), &len) ||
        len != 32)
        fail("HMAC-SHA256");
    return out;
}

Bytes hkdf_sha256(const Bytes& ikm, const Bytes& salt, std::string_view info, size_t out_len) {
    KdfCtx ctx = new_kdf("HKDF");
    OSSL_PARAM params[5];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA256"), 0);
    params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size());
    if (!salt.empty())
        params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
    params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size());
    params[p] = OSSL_PARAM_construct_end();

    Bytes out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) fail("HKDF derive");
    return out;
}

Bytes argon2id(const Bytes& password, const Bytes& salt, const Bytes& secret,
               const Argon2Params& prm, size_t out_len) {
    if (salt.size() < 8) throw CryptoError("argon2id: salt must be >= 8 bytes");
    KdfCtx ctx = new_kdf("ARGON2ID");

    uint32_t iter = prm.iterations, mem = prm.memory_kib, lanes = prm.lanes, threads = 1;
    OSSL_PARAM params[8];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<uint8_t*>(password.data()), password.size());
    params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
    if (!secret.empty())
        params[p++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, const_cast<uint8_t*>(secret.data()), secret.size());
    params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
    params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
    params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    params[p++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    params[p] = OSSL_PARAM_construct_end();

    Bytes out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) fail("Argon2id derive");
    return out;
}

// ---------------------------------------------------------------------------
Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& plaintext, std::string_view aad) {
    if (key.size() != kKeySize) throw CryptoError("aes-gcm: key must be 32 bytes");
    const Bytes nonce = random_bytes(kNonceSize);
    const uint8_t version = kFormatV1;

    Bytes out(1 + kNonceSize + plaintext.size() + kTagSize);
    out[0] = version;
    std::copy(nonce.begin(), nonce.end(), out.begin() + 1);
    uint8_t* ct = out.data() + 1 + kNonceSize;

    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) fail("EVP_CIPHER_CTX_new");
    int len = 0;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) != 1)
        fail("EncryptInit");
    // AAD = version byte || caller context
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &len, &version, 1) != 1) fail("EncryptUpdate(aad)");
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const uint8_t*>(aad.data()),
                          checked_int(aad.size())) != 1)
        fail("EncryptUpdate(aad)");
    int written = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), ct, &len, plaintext.data(), checked_int(plaintext.size())) != 1)
            fail("EncryptUpdate");
        written = len;
    }
    if (EVP_EncryptFinal_ex(ctx.get(), ct + written, &len) != 1) fail("EncryptFinal");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kTagSize, ct + plaintext.size()) != 1)
        fail("GET_TAG");
    return out;
}

Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& blob, std::string_view aad) {
    if (key.size() != kKeySize) throw CryptoError("aes-gcm: key must be 32 bytes");
    if (blob.size() < 1 + kNonceSize + kTagSize) throw CryptoError("aes-gcm: blob too short");
    if (blob[0] != kFormatV1) throw CryptoError("aes-gcm: unsupported format version");

    const uint8_t* nonce = blob.data() + 1;
    const uint8_t* ct = nonce + kNonceSize;
    const size_t ct_len = blob.size() - 1 - kNonceSize - kTagSize;
    const uint8_t* tag = ct + ct_len;

    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) fail("EVP_CIPHER_CTX_new");
    int len = 0;
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce) != 1)
        fail("DecryptInit");
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &len, blob.data(), 1) != 1) fail("DecryptUpdate(aad)");
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const uint8_t*>(aad.data()),
                          checked_int(aad.size())) != 1)
        fail("DecryptUpdate(aad)");

    Bytes pt(ct_len);
    int written = 0;
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), pt.data(), &len, ct, checked_int(ct_len)) != 1)
            fail("DecryptUpdate");
        written = len;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTagSize, const_cast<uint8_t*>(tag)) != 1)
        fail("SET_TAG");
    if (EVP_DecryptFinal_ex(ctx.get(), pt.data() + written, &len) != 1) {
        secure_zero(pt);
        ERR_clear_error();
        throw CryptoError("aes-gcm: authentication failed (wrong key or tampered data)");
    }
    return pt;
}

// ---------------------------------------------------------------------------
X25519KeyPair x25519_generate() {
    Pkey pk(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    if (!pk) fail("X25519 keygen");
    X25519KeyPair kp{Bytes(kKeySize), Bytes(kKeySize)};
    size_t l1 = kKeySize, l2 = kKeySize;
    if (EVP_PKEY_get_raw_private_key(pk.get(), kp.priv.data(), &l1) != 1 ||
        EVP_PKEY_get_raw_public_key(pk.get(), kp.pub.data(), &l2) != 1 || l1 != kKeySize ||
        l2 != kKeySize)
        fail("X25519 export");
    return kp;
}

Bytes x25519_public(const Bytes& priv) {
    if (priv.size() != kKeySize) throw CryptoError("x25519: keys must be 32 bytes");
    Pkey self(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
    Bytes pub(kKeySize);
    size_t len = pub.size();
    if (!self || EVP_PKEY_get_raw_public_key(self.get(), pub.data(), &len) != 1 || len != kKeySize)
        fail("X25519 public key");
    return pub;
}

Bytes x25519_shared_secret(const Bytes& priv, const Bytes& peer_pub) {
    if (priv.size() != kKeySize || peer_pub.size() != kKeySize)
        throw CryptoError("x25519: keys must be 32 bytes");
    Pkey self(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
    Pkey peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub.data(), peer_pub.size()));
    if (!self || !peer) fail("X25519 load key");
    PkeyCtx ctx(EVP_PKEY_CTX_new(self.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1)
        fail("X25519 derive init");
    Bytes secret(kKeySize);
    size_t len = secret.size();
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &len) != 1 || len != kKeySize)
        fail("X25519 derive");  // OpenSSL rejects low-order points (all-zero output)
    return secret;
}

}  // namespace sn::crypto
