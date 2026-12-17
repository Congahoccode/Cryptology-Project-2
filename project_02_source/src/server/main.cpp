// SecureNotes server: stores only ciphertext, authenticates users, issues JWTs
// and enforces time/view limits on shares.
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "common/crypto.hpp"
#include "common/jwt.hpp"
#include "common/protocol.hpp"
#include "server/store.hpp"

namespace fs = std::filesystem;
using nlohmann::json;
using sn::crypto::Bytes;
namespace crypto = sn::crypto;
namespace protocol = sn::protocol;
using namespace sn::server;

namespace {

constexpr int64_t kTokenTtl = 60 * 60;             // JWT lifetime: 1 hour
constexpr int64_t kMaxShareTtl = 30 * 24 * 3600;   // 30 days
constexpr size_t kMaxPayload = 32 * 1024 * 1024;   // 32 MiB request body
constexpr int64_t kMaxFailedLogins = 5;            // consecutive failures before lockout
constexpr int64_t kLockoutSeconds = 15 * 60;       // lockout duration

struct ServerSecrets {
    Bytes pepper;   // mixed into Argon2id as "secret"; kept outside the DB
    Bytes jwt_key;  // HMAC key for HS256
};

ServerSecrets load_or_create_secrets(const fs::path& path) {
    ServerSecrets s;
    if (fs::exists(path)) {
        std::ifstream f(path);
        json j = json::parse(f);
        s.pepper = crypto::b64_decode(j.at("pepper").get<std::string>());
        s.jwt_key = crypto::b64_decode(j.at("jwt_key").get<std::string>());
        return s;
    }
    s.pepper = crypto::random_bytes(32);
    s.jwt_key = crypto::random_bytes(32);
    json j{{"pepper", crypto::b64_encode(s.pepper)}, {"jwt_key", crypto::b64_encode(s.jwt_key)}};
    if (path.has_parent_path()) fs::create_directories(path.parent_path());
    {
        std::ofstream f(path, std::ios::trunc);
        f << j.dump(2);
    }
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    std::cerr << "[server] generated new secrets at " << path << "\n";
    return s;
}

void reply(httplib::Response& res, int status, const json& body) {
    res.status = status;
    res.set_content(body.dump(), "application/json");
}
void error(httplib::Response& res, int status, const std::string& msg) {
    reply(res, status, json{{"error", msg}});
}

// Decode a base64 field from a JSON body, with an optional exact size check.
Bytes b64_field(const json& body, const char* key, size_t exact_size = 0) {
    Bytes b = crypto::b64_decode(body.at(key).get<std::string>());
    if (exact_size && b.size() != exact_size)
        throw std::invalid_argument(std::string("bad length for field ") + key);
    return b;
}

class App {
public:
    App(Store& store, ServerSecrets secrets) : store_(store), secrets_(std::move(secrets)) {
        // Dummy hash so that logins for unknown users cost the same time.
        dummy_salt_ = crypto::random_bytes(16);
    }

    void routes(httplib::Server& svr) {
        svr.Post("/api/register", [this](auto& rq, auto& rs) { handle_register(rq, rs); });
        svr.Post("/api/login", [this](auto& rq, auto& rs) { handle_login(rq, rs); });
        svr.Get(R"(/api/users/([A-Za-z0-9_]{3,32})/pubkey)", [this](auto& rq, auto& rs) { handle_pubkey(rq, rs); });

        svr.Get("/api/notes", [this](auto& rq, auto& rs) { handle_list_notes(rq, rs); });
        svr.Post("/api/notes", [this](auto& rq, auto& rs) { handle_upload(rq, rs); });
        svr.Get(R"(/api/notes/([0-9a-f]{32}))", [this](auto& rq, auto& rs) { handle_get_note(rq, rs); });
        svr.Delete(R"(/api/notes/([0-9a-f]{32}))", [this](auto& rq, auto& rs) { handle_delete_note(rq, rs); });

        svr.Post(R"(/api/notes/([0-9a-f]{32})/shares)", [this](auto& rq, auto& rs) { handle_create_share(rq, rs); });
        svr.Get("/api/shares", [this](auto& rq, auto& rs) { handle_list_shares(rq, rs); });
        svr.Delete(R"(/api/shares/([A-Za-z0-9_-]{43}))", [this](auto& rq, auto& rs) { handle_revoke(rq, rs); });
        svr.Get(R"(/api/s/([A-Za-z0-9_-]{43}))", [this](auto& rq, auto& rs) { handle_access_share(rq, rs); });
    }

private:
    Store& store_;
    ServerSecrets secrets_;
    Bytes dummy_salt_;

    Bytes hash_auth_key(const Bytes& auth_key, const Bytes& salt) const {
        return crypto::argon2id(auth_key, salt, secrets_.pepper, protocol::kServerArgon2, 32);
    }

    // Returns the username from a valid "Authorization: Bearer <jwt>", or "".
    std::string authenticate(const httplib::Request& req) {
        const std::string h = req.get_header_value("Authorization");
        const std::string prefix = "Bearer ";
        if (h.compare(0, prefix.size(), prefix) != 0) return "";
        auto claims = sn::jwt::verify(secrets_.jwt_key, h.substr(prefix.size()), now_unix());
        if (!claims) return "";
        std::string user = (*claims)["sub"].get<std::string>();
        std::lock_guard lk(store_.mu);
        return store_.users.count(user) ? user : "";
    }

    // ---------------------------------------------------------------- auth
    void handle_register(const httplib::Request& req, httplib::Response& res) {
        json body = json::parse(req.body);
        const std::string username = body.at("username").get<std::string>();
        if (!protocol::valid_username(username)) return error(res, 400, "invalid username");
        Bytes auth_key = b64_field(body, "auth_key", 32);
        b64_field(body, "identity_pub", 32);
        Bytes wrapped = b64_field(body, "identity_wrapped");
        if (wrapped.size() > 256) return error(res, 400, "identity_wrapped too large");

        {
            std::lock_guard lk(store_.mu);
            if (store_.users.count(username)) return error(res, 409, "username already exists");
        }
        User u;
        u.username = username;
        Bytes salt = crypto::random_bytes(16);
        u.salt = crypto::b64_encode(salt);
        u.hash = crypto::b64_encode(hash_auth_key(auth_key, salt));  // slow: done outside the lock
        u.t = protocol::kServerArgon2.iterations;
        u.m = protocol::kServerArgon2.memory_kib;
        u.p = protocol::kServerArgon2.lanes;
        u.identity_pub = body["identity_pub"].get<std::string>();
        u.identity_wrapped = body["identity_wrapped"].get<std::string>();
        u.created_at = now_unix();
        crypto::secure_zero(auth_key);

        std::lock_guard lk(store_.mu);
        if (!store_.users.emplace(username, u).second) return error(res, 409, "username already exists");
        store_.save();
        reply(res, 201, json{{"username", username}});
    }

    void handle_login(const httplib::Request& req, httplib::Response& res) {
        json body = json::parse(req.body);
        const std::string username = body.at("username").get<std::string>();
        Bytes auth_key = b64_field(body, "auth_key", 32);

        std::optional<User> user;
        int64_t now = now_unix();
        {
            std::lock_guard lk(store_.mu);
            auto it = store_.users.find(username);
            if (it != store_.users.end()) {
                User& u = it->second;
                if (u.failed_attempts >= kMaxFailedLogins) {
                    if (u.locked_until > now)
                        return error(res, 429, "account locked after " + std::to_string(kMaxFailedLogins) +
                                                   " failed attempts, retry in " +
                                                   std::to_string(u.locked_until - now) + "s");
                    u.failed_attempts = 0;  // lock period is over
                }
                // Count the attempt *before* the slow hash, so parallel guesses
                // cannot exceed the limit.
                ++u.failed_attempts;
                user = u;
            }
        }
        bool ok = false;
        if (user) {
            crypto::Argon2Params prm{user->t, user->m, user->p};
            Bytes h = crypto::argon2id(auth_key, crypto::b64_decode(user->salt), secrets_.pepper, prm, 32);
            ok = crypto::ct_equal(h, crypto::b64_decode(user->hash));
        } else {
            hash_auth_key(auth_key, dummy_salt_);  // equalize timing
        }
        crypto::secure_zero(auth_key);

        now = now_unix();
        if (user) {
            std::lock_guard lk(store_.mu);
            auto it = store_.users.find(username);
            if (it != store_.users.end()) {
                User& u = it->second;
                if (ok) {
                    u.failed_attempts = 0;
                    u.locked_until = 0;
                } else if (u.failed_attempts >= kMaxFailedLogins) {
                    u.locked_until = now + kLockoutSeconds;
                    std::cerr << "[server] account '" << username << "' locked for " << kLockoutSeconds << "s\n";
                }
                store_.save();
            }
        }
        if (!ok) return error(res, 401, "invalid username or password");

        json claims{{"sub", username},
                    {"iat", now},
                    {"exp", now + kTokenTtl},
                    {"jti", crypto::b64url_encode(crypto::random_bytes(16))}};
        reply(res, 200, json{{"token", sn::jwt::sign(secrets_.jwt_key, claims)},
                             {"expires_at", now + kTokenTtl},
                             {"identity_pub", user->identity_pub},
                             {"identity_wrapped", user->identity_wrapped}});
    }

    void handle_pubkey(const httplib::Request& req, httplib::Response& res) {
        if (authenticate(req).empty()) return error(res, 401, "unauthorized");
        std::lock_guard lk(store_.mu);
        auto it = store_.users.find(req.matches[1]);
        if (it == store_.users.end()) return error(res, 404, "user not found");
        reply(res, 200, json{{"username", it->first}, {"identity_pub", it->second.identity_pub}});
    }

    // --------------------------------------------------------------- notes
    void handle_upload(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        json body = json::parse(req.body);
        const std::string id = body.at("id").get<std::string>();
        if (!protocol::valid_note_id(id)) return error(res, 400, "invalid note id");
        Bytes blob = b64_field(body, "blob");
        b64_field(body, "wrapped_key");

        Note n;
        n.id = id;
        n.owner = user;
        n.filename = protocol::sanitize_filename(body.value("filename", "note.bin"));
        n.wrapped_key = body["wrapped_key"].get<std::string>();
        n.size = static_cast<int64_t>(blob.size());
        n.created_at = now_unix();

        std::lock_guard lk(store_.mu);
        if (store_.notes.count(id)) return error(res, 409, "note id already exists");
        store_.write_note_blob(id, blob);
        store_.notes.emplace(id, n);
        store_.save();
        reply(res, 201, json{{"id", id}});
    }

    void handle_list_notes(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        std::lock_guard lk(store_.mu);
        json arr = json::array();
        for (const auto& [id, n] : store_.notes) {
            if (n.owner != user) continue;
            int64_t active = 0;
            for (const auto& [_, s] : store_.shares)
                if (s.note_id == id) ++active;
            arr.push_back({{"id", id}, {"filename", n.filename}, {"size", n.size},
                           {"created_at", n.created_at}, {"active_shares", active}});
        }
        reply(res, 200, json{{"notes", arr}});
    }

    void handle_get_note(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        std::lock_guard lk(store_.mu);
        auto it = store_.notes.find(req.matches[1]);
        // 404 for both "missing" and "not yours": do not leak existence.
        if (it == store_.notes.end() || it->second.owner != user) return error(res, 404, "note not found");
        const Note& n = it->second;
        reply(res, 200, json{{"id", n.id}, {"filename", n.filename}, {"wrapped_key", n.wrapped_key},
                             {"blob", crypto::b64_encode(store_.read_note_blob(n.id))}});
    }

    void handle_delete_note(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        std::lock_guard lk(store_.mu);
        auto it = store_.notes.find(req.matches[1]);
        if (it == store_.notes.end() || it->second.owner != user) return error(res, 404, "note not found");
        store_.remove_note(it->first);
        store_.save();
        reply(res, 200, json{{"deleted", true}});
    }

    // -------------------------------------------------------------- shares
    void handle_create_share(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        const std::string note_id = req.matches[1];
        json body = json::parse(req.body);

        Share s;
        s.type = body.at("type").get<std::string>();
        if (s.type != "link" && s.type != "user") return error(res, 400, "type must be link or user");
        int64_t ttl = body.at("expires_in").get<int64_t>();
        if (ttl <= 0 || ttl > kMaxShareTtl) return error(res, 400, "expires_in out of range");
        s.max_views = body.value("max_views", int64_t{0});
        if (s.max_views < 0) return error(res, 400, "max_views must be >= 0");
        Bytes blob = b64_field(body, "blob");
        if (s.type == "user") {
            s.recipient = body.at("recipient").get<std::string>();
            b64_field(body, "eph_pub", 32);
            s.eph_pub = body["eph_pub"].get<std::string>();
            if (s.recipient == user) return error(res, 400, "cannot share with yourself");
        }

        std::lock_guard lk(store_.mu);
        auto it = store_.notes.find(note_id);
        if (it == store_.notes.end() || it->second.owner != user) return error(res, 404, "note not found");
        if (s.type == "user" && !store_.users.count(s.recipient)) return error(res, 404, "recipient not found");

        s.token = crypto::b64url_encode(crypto::random_bytes(32));  // 256-bit unguessable id
        s.note_id = note_id;
        s.owner = user;
        s.filename = it->second.filename;
        s.created_at = now_unix();
        s.expires_at = s.created_at + ttl;
        store_.write_share_blob(s.token, blob);
        store_.shares.emplace(s.token, s);
        store_.save();
        reply(res, 201, json{{"token", s.token}, {"expires_at", s.expires_at}});
    }

    void handle_list_shares(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        const int64_t now = now_unix();
        std::lock_guard lk(store_.mu);
        json owned = json::array(), received = json::array();
        for (const auto& [tok, s] : store_.shares) {
            if (s.expires_at <= now) continue;
            json e{{"token", tok}, {"note_id", s.note_id}, {"filename", s.filename}, {"type", s.type},
                   {"expires_at", s.expires_at}, {"views", s.views}, {"max_views", s.max_views}};
            if (s.owner == user) {
                e["recipient"] = s.recipient;
                owned.push_back(e);
            }
            if (s.type == "user" && s.recipient == user) {
                e["from"] = s.owner;
                received.push_back(e);
            }
        }
        reply(res, 200, json{{"owned", owned}, {"received", received}});
    }

    void handle_revoke(const httplib::Request& req, httplib::Response& res) {
        std::string user = authenticate(req);
        if (user.empty()) return error(res, 401, "unauthorized");
        std::lock_guard lk(store_.mu);
        auto it = store_.shares.find(req.matches[1]);
        if (it == store_.shares.end() || it->second.owner != user) return error(res, 404, "share not found");
        store_.remove_share(it->first);
        store_.save();
        reply(res, 200, json{{"revoked", true}});
    }

    // Accessing a share: link shares are public (key lives in the URL fragment,
    // never sent here); user shares require the recipient's JWT.
    void handle_access_share(const httplib::Request& req, httplib::Response& res) {
        const std::string token = req.matches[1];
        const std::string caller = authenticate(req);  // may be empty
        const int64_t now = now_unix();

        std::lock_guard lk(store_.mu);
        auto it = store_.shares.find(token);
        if (it == store_.shares.end()) return error(res, 404, "share not found");
        Share& s = it->second;
        if (s.expires_at <= now || (s.max_views > 0 && s.views >= s.max_views)) {
            store_.remove_share(token);
            store_.save();
            return error(res, 410, "share expired");
        }
        if (s.type == "user" && caller != s.recipient) return error(res, 404, "share not found");

        json out{{"type", s.type}, {"note_id", s.note_id}, {"filename", s.filename}, {"owner", s.owner},
                 {"expires_at", s.expires_at}, {"blob", crypto::b64_encode(store_.read_share_blob(token))}};
        if (s.type == "user") out["eph_pub"] = s.eph_pub;
        ++s.views;
        if (s.max_views > 0 && s.views >= s.max_views) store_.remove_share(token);  // burn after reading
        store_.save();
        reply(res, 200, out);
    }
};

void usage() {
    std::cerr << "usage: sn_server [--host 127.0.0.1] [--port 8443] [--data ./server_data]\n"
                 "                 [--secret ./server_secret.json]\n"
                 "                 [--cert ./certs/server.crt] [--key ./certs/server.key]\n"
                 "(generate a dev CA + server certificate with scripts/gen_certs.sh)\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    int port = 8443;
    fs::path data_dir = "./server_data";
    fs::path secret_path = "./server_secret.json";
    std::string cert_path = "./certs/server.crt";
    std::string key_path = "./certs/server.key";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { usage(); std::exit(2); }
            return argv[++i];
        };
        if (a == "--host") host = next();
        else if (a == "--port") port = std::stoi(next());
        else if (a == "--data") data_dir = next();
        else if (a == "--secret") secret_path = next();
        else if (a == "--cert") cert_path = next();
        else if (a == "--key") key_path = next();
        else { usage(); return a == "-h" || a == "--help" ? 0 : 2; }
    }

    try {
        Store store(data_dir);
        store.load();
        App app(store, load_or_create_secrets(secret_path));

        if (!fs::exists(cert_path) || !fs::exists(key_path)) {
            std::cerr << "[server] missing TLS certificate/key (" << cert_path << ", " << key_path
                      << "); run scripts/gen_certs.sh first\n";
            return 1;
        }
        httplib::SSLServer svr(cert_path.c_str(), key_path.c_str());
        if (!svr.is_valid()) {
            std::cerr << "[server] cannot load TLS certificate/key\n";
            return 1;
        }
        // Only TLS 1.2+ (TLS 1.0/1.1 are deprecated, RFC 8996).
        SSL_CTX_set_min_proto_version(svr.ssl_context(), TLS1_2_VERSION);
        svr.set_payload_max_length(kMaxPayload);
        svr.set_exception_handler([](const auto&, auto& res, std::exception_ptr ep) {
            try {
                std::rethrow_exception(ep);
            } catch (const json::exception& e) {
                error(res, 400, std::string("bad request: ") + e.what());
            } catch (const std::invalid_argument& e) {
                error(res, 400, e.what());
            } catch (const crypto::CryptoError&) {
                error(res, 400, "bad request");
            } catch (const std::exception& e) {
                std::cerr << "[server] internal error: " << e.what() << "\n";
                error(res, 500, "internal server error");
            }
        });
        svr.set_logger([](const auto& rq, const auto& rs) {
            std::cerr << "[server] " << rq.method << " " << rq.path << " -> " << rs.status << "\n";
        });
        app.routes(svr);

        // Background janitor: delete expired/used-up shares from disk.
        std::thread([&store] {
            for (;;) {
                std::this_thread::sleep_for(std::chrono::seconds(30));
                std::lock_guard lk(store.mu);
                if (store.purge_expired(now_unix()) > 0) store.save();
            }
        }).detach();

        std::cerr << "[server] listening on https://" << host << ":" << port << "\n";
        if (!svr.listen(host, port)) {
            std::cerr << "[server] failed to bind " << host << ":" << port << "\n";
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "[server] fatal: " << e.what() << "\n";
        return 1;
    }
}
