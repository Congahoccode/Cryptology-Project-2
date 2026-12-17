// Protocol-level constants and key derivations shared by client, server and tests.
#pragma once

#include <string>
#include <string_view>

#include "common/crypto.hpp"

namespace sn::protocol {

using crypto::Bytes;

// Client-side password stretching (runs on the user's machine).
// OWASP 2023+ recommendation for Argon2id is m >= 19 MiB, t >= 2, p = 1.
inline constexpr crypto::Argon2Params kClientArgon2{3, 64 * 1024, 1};
// Server-side hashing of the auth key (salt + pepper).
inline constexpr crypto::Argon2Params kServerArgon2{2, 19 * 1024, 1};

// Keys derived from (username, password) on the client.
//   auth_key: sent to the server as the "password"; server re-hashes it.
//   enc_key : never leaves the client; wraps note keys and the identity key.
struct UserKeys {
    Bytes auth_key;
    Bytes enc_key;
    void wipe() {
        crypto::secure_zero(auth_key);
        crypto::secure_zero(enc_key);
    }
};
UserKeys derive_user_keys(const std::string& username, const std::string& password);

// Session key for user-to-user sharing (ephemeral-static X25519 + HKDF).
// The transcript (both public keys + note id) is bound into the derivation.
Bytes derive_share_key(const Bytes& dh_secret, const Bytes& eph_pub, const Bytes& recipient_pub,
                       const std::string& note_id);

// Short fingerprint of a public key, for out-of-band verification.
std::string fingerprint(const Bytes& pub);

// Associated-data labels: bind every ciphertext to its role and object id,
// so a blob cannot be swapped for another one on the server unnoticed.
inline std::string aad_note(const std::string& id) { return "sn/v1/note/" + id; }
inline std::string aad_note_key(const std::string& id) { return "sn/v1/note-key/" + id; }
inline std::string aad_share(const std::string& id) { return "sn/v1/share/" + id; }
inline std::string aad_identity(const std::string& user) { return "sn/v1/identity/" + user; }

// ---- input validation ----
bool valid_username(std::string_view u);   // [A-Za-z0-9_]{3,32}
bool valid_note_id(std::string_view id);   // 32 lowercase hex chars
bool valid_share_token(std::string_view t);  // 43 base64url chars (32 bytes)
std::string sanitize_filename(std::string_view name);

}  // namespace sn::protocol
