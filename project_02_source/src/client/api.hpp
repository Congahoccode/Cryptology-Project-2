// HTTP/JSON client for the SecureNotes server + local session storage.
#pragma once

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>

#include <nlohmann/json.hpp>

namespace sn::client {

struct ApiError : std::runtime_error {
    int status;
    ApiError(int s, const std::string& msg) : std::runtime_error(msg), status(s) {}
};

class Api {
public:
    explicit Api(std::string base_url, std::string bearer = "");
    nlohmann::json get(const std::string& path) const;
    nlohmann::json post(const std::string& path, const nlohmann::json& body) const;
    nlohmann::json del(const std::string& path) const;
    const std::string& base_url() const { return base_; }

private:
    std::string base_;
    std::string bearer_;
};

// Local session: ~/.securenotes/session.json (or $SN_HOME/session.json), mode 0600.
// Holds the JWT and the user's enc_key for the lifetime of the login.
struct Session {
    std::string server;
    std::string username;
    std::string token;
    int64_t expires_at = 0;
    std::string enc_key;           // b64
    std::string identity_pub;      // b64
    std::string identity_wrapped;  // b64
};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Session, server, username, token, expires_at, enc_key, identity_pub,
                                   identity_wrapped)

std::filesystem::path session_dir();
std::optional<Session> load_session();
void save_session(const Session& s);
void clear_session();

}  // namespace sn::client
