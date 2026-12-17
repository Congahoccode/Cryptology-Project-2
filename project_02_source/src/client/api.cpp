#include "client/api.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cstdlib>
#include <fstream>

#include <httplib.h>

namespace fs = std::filesystem;
using nlohmann::json;

namespace sn::client {

namespace {

json handle(const httplib::Result& r) {
    if (!r) throw ApiError(0, "cannot reach server: " + httplib::to_string(r.error()));
    json body;
    try {
        body = r->body.empty() ? json::object() : json::parse(r->body);
    } catch (const json::exception&) {
        throw ApiError(r->status, "server returned non-JSON response (HTTP " + std::to_string(r->status) + ")");
    }
    if (r->status < 200 || r->status >= 300)
        throw ApiError(r->status, body.value("error", "HTTP " + std::to_string(r->status)));
    return body;
}

}  // namespace

Api::Api(std::string base_url, std::string bearer) : base_(std::move(base_url)), bearer_(std::move(bearer)) {
    while (!base_.empty() && base_.back() == '/') base_.pop_back();
}

// CA used to verify the server certificate:
//   $SN_CA_CERT  >  <session dir>/ca.crt  >  system trust store.
static std::string ca_cert_path() {
    if (const char* e = std::getenv("SN_CA_CERT"); e && *e) return e;
    fs::path p = session_dir() / "ca.crt";
    return fs::exists(p) ? p.string() : std::string();
}

static httplib::Client make_client(const std::string& base, const std::string& bearer) {
    if (base.rfind("https://", 0) != 0)
        throw ApiError(0, "refusing non-HTTPS server URL: " + base);
    httplib::Client cli(base);
    cli.enable_server_certificate_verification(true);
    cli.enable_server_hostname_verification(true);
    if (std::string ca = ca_cert_path(); !ca.empty()) cli.set_ca_cert_path(ca.c_str());
    cli.set_connection_timeout(5);
    cli.set_read_timeout(30);
    if (!bearer.empty()) cli.set_bearer_token_auth(bearer);
    return cli;
}

json Api::get(const std::string& path) const {
    auto cli = make_client(base_, bearer_);
    return handle(cli.Get(path));
}

json Api::post(const std::string& path, const json& body) const {
    auto cli = make_client(base_, bearer_);
    return handle(cli.Post(path, body.dump(), "application/json"));
}

json Api::del(const std::string& path) const {
    auto cli = make_client(base_, bearer_);
    return handle(cli.Delete(path));
}

// ---------------------------------------------------------------- session
fs::path session_dir() {
    if (const char* h = std::getenv("SN_HOME"); h && *h) return h;
    const char* home = std::getenv("HOME");
    return fs::path(home ? home : ".") / ".securenotes";
}

std::optional<Session> load_session() {
    fs::path p = session_dir() / "session.json";
    std::ifstream f(p);
    if (!f) return std::nullopt;
    try {
        return json::parse(f).get<Session>();
    } catch (const json::exception&) {
        return std::nullopt;
    }
}

void save_session(const Session& s) {
    fs::path dir = session_dir();
    fs::create_directories(dir);
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
    const std::string data = json(s).dump(2);
    const std::string p = (dir / "session.json").string();
    // create with 0600 from the start (no window where it is world-readable)
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) throw std::runtime_error("cannot write session file " + p);
    ::fchmod(fd, 0600);
    ssize_t w = ::write(fd, data.data(), data.size());
    ::close(fd);
    if (w != static_cast<ssize_t>(data.size())) throw std::runtime_error("short write: " + p);
}

void clear_session() {
    std::error_code ec;
    fs::remove(session_dir() / "session.json", ec);
}

}  // namespace sn::client
