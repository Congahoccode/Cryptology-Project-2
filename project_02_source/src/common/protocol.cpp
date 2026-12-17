#include "common/protocol.hpp"

#include <algorithm>

namespace sn::protocol {

UserKeys derive_user_keys(const std::string& username, const std::string& password) {
    // Deterministic per-user salt so the client can derive keys before talking
    // to the server. The server still applies its own random salt + pepper.
    Bytes salt = crypto::sha256(crypto::to_bytes("securenotes/v1/user-salt/" + username));
    salt.resize(16);

    Bytes pw = crypto::to_bytes(password);
    Bytes master = crypto::argon2id(pw, salt, {}, kClientArgon2, 32);
    crypto::secure_zero(pw);

    UserKeys k;
    k.auth_key = crypto::hkdf_sha256(master, {}, "securenotes/v1/auth", 32);
    k.enc_key = crypto::hkdf_sha256(master, {}, "securenotes/v1/enc", 32);
    crypto::secure_zero(master);
    return k;
}

Bytes derive_share_key(const Bytes& dh_secret, const Bytes& eph_pub, const Bytes& recipient_pub,
                       const std::string& note_id) {
    Bytes salt;
    salt.reserve(eph_pub.size() + recipient_pub.size());
    salt.insert(salt.end(), eph_pub.begin(), eph_pub.end());
    salt.insert(salt.end(), recipient_pub.begin(), recipient_pub.end());
    return crypto::hkdf_sha256(dh_secret, salt, "securenotes/v1/share-key/" + note_id, 32);
}

std::string fingerprint(const Bytes& pub) {
    std::string hex = crypto::hex_encode(crypto::sha256(pub)).substr(0, 32);
    std::string out;
    for (size_t i = 0; i < hex.size(); i += 4) {
        if (i) out += ':';
        out += hex.substr(i, 4);
    }
    return out;
}

bool valid_username(std::string_view u) {
    if (u.size() < 3 || u.size() > 32) return false;
    return std::all_of(u.begin(), u.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    });
}

bool valid_note_id(std::string_view id) {
    return id.size() == 32 && std::all_of(id.begin(), id.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

bool valid_share_token(std::string_view t) {
    return t.size() == 43 && std::all_of(t.begin(), t.end(), [](char c) {
               return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_';
           });
}

std::string sanitize_filename(std::string_view name) {
    // keep only the last path component, drop control chars and separators
    auto pos = name.find_last_of("/\\");
    if (pos != std::string_view::npos) name.remove_prefix(pos + 1);
    std::string out;
    for (char c : name) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || uc == 0x7f) continue;
        out += c;
    }
    if (out.empty() || out == "." || out == "..") out = "note.bin";
    if (out.size() > 200) out.resize(200);
    return out;
}

}  // namespace sn::protocol
