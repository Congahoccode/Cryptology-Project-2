// Very small persistent store: metadata in one JSON file, ciphertext blobs as
// separate files. The server only ever sees ciphertext + public metadata.
#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "common/crypto.hpp"

namespace sn::server {

struct User {
    std::string username;
    std::string salt;   // b64, random per user
    std::string hash;   // b64, Argon2id(auth_key, salt, pepper)
    uint32_t t = 0, m = 0, p = 0;  // Argon2 params used for this hash
    std::string identity_pub;      // b64 X25519 public key
    std::string identity_wrapped;  // b64 AES-GCM(enc_key, X25519 private key)
    int64_t created_at = 0;
};

struct Note {
    std::string id;
    std::string owner;
    std::string filename;
    std::string wrapped_key;  // b64 AES-GCM(enc_key, note_key)
    int64_t size = 0;         // ciphertext size
    int64_t created_at = 0;
};

struct Share {
    std::string token;
    std::string note_id;
    std::string owner;
    std::string type;       // "link" | "user"
    std::string recipient;  // only for type == "user"
    std::string eph_pub;    // only for type == "user", b64 X25519 ephemeral public key
    std::string filename;
    int64_t created_at = 0;
    int64_t expires_at = 0;
    int64_t max_views = 0;  // 0 = unlimited
    int64_t views = 0;
};

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(User, username, salt, hash, t, m, p, identity_pub, identity_wrapped, created_at)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Note, id, owner, filename, wrapped_key, size, created_at)
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Share, token, note_id, owner, type, recipient, eph_pub, filename,
                                   created_at, expires_at, max_views, views)

class Store {
public:
    explicit Store(std::filesystem::path dir);

    // All map access must hold `mu`.
    std::mutex mu;
    std::map<std::string, User> users;
    std::map<std::string, Note> notes;
    std::map<std::string, Share> shares;

    void load();
    void save();  // atomic (write tmp + rename); caller holds `mu`

    void write_note_blob(const std::string& id, const crypto::Bytes& data);
    crypto::Bytes read_note_blob(const std::string& id) const;
    void write_share_blob(const std::string& token, const crypto::Bytes& data);
    crypto::Bytes read_share_blob(const std::string& token) const;

    // caller holds `mu`
    void remove_share(const std::string& token);
    void remove_note(const std::string& id);  // also removes its shares
    size_t purge_expired(int64_t now);

private:
    std::filesystem::path dir_;
};

int64_t now_unix();

}  // namespace sn::server
