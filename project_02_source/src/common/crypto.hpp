// Thin, misuse-resistant wrappers over OpenSSL 3.x primitives.
// Every function throws sn::crypto::CryptoError on failure; nothing returns
// "partially valid" data.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sn::crypto {

using Bytes = std::vector<uint8_t>;

struct CryptoError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

constexpr size_t kKeySize = 32;    // AES-256 / X25519 key size
constexpr size_t kNonceSize = 12;  // 96-bit GCM nonce (NIST SP 800-38D)
constexpr size_t kTagSize = 16;    // 128-bit GCM tag
constexpr uint8_t kFormatV1 = 0x01;

// ---- randomness & memory hygiene ----
Bytes random_bytes(size_t n);
void secure_zero(Bytes& b);
void secure_zero(std::string& s);
bool ct_equal(const Bytes& a, const Bytes& b);  // constant-time compare

// ---- encodings ----
std::string b64_encode(const Bytes& data);
Bytes b64_decode(std::string_view s);
std::string b64url_encode(const Bytes& data);  // no padding
Bytes b64url_decode(std::string_view s);
std::string hex_encode(const Bytes& data);
Bytes to_bytes(std::string_view s);

// ---- hashing / MAC / KDF ----
Bytes sha256(const Bytes& data);
Bytes hmac_sha256(const Bytes& key, std::string_view data);
Bytes hkdf_sha256(const Bytes& ikm, const Bytes& salt, std::string_view info, size_t out_len);

struct Argon2Params {
    uint32_t iterations;   // t
    uint32_t memory_kib;   // m
    uint32_t lanes;        // p
};
// secret = optional pepper (Argon2 "secret" input), may be empty.
Bytes argon2id(const Bytes& password, const Bytes& salt, const Bytes& secret,
               const Argon2Params& params, size_t out_len);

// ---- AEAD: AES-256-GCM ----
// Output layout: version(1) | nonce(12) | ciphertext | tag(16).
// The version byte is authenticated together with `aad`.
Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& plaintext, std::string_view aad);
// Throws CryptoError if the key is wrong or the data/aad was tampered with.
Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& blob, std::string_view aad);

// ---- Diffie-Hellman: X25519 ----
struct X25519KeyPair {
    Bytes priv;  // 32 bytes
    Bytes pub;   // 32 bytes
};
X25519KeyPair x25519_generate();
// Recompute the public key belonging to a raw private key.
Bytes x25519_public(const Bytes& priv);
Bytes x25519_shared_secret(const Bytes& priv, const Bytes& peer_pub);

}  // namespace sn::crypto
