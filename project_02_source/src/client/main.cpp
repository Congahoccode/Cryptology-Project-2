// SecureNotes CLI client. All encryption/decryption happens here; the server
// only ever receives ciphertext, wrapped keys and public keys.
#include <termios.h>
#include <unistd.h>
#include <fcntl.h>

#include <charconv>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <vector>

#include "client/api.hpp"
#include "common/crypto.hpp"
#include "common/protocol.hpp"

namespace fs = std::filesystem;
using nlohmann::json;
using sn::crypto::Bytes;
namespace crypto = sn::crypto;
namespace protocol = sn::protocol;
using namespace sn::client;

namespace {

const char* kDefaultServer = "https://localhost:8443";
// The server caps a request body at 32 MiB and base64 adds 1/3.
constexpr std::uintmax_t kMaxFileSize = 23 * 1024 * 1024;

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Value of --server, empty if the flag was not given.
std::string g_server_flag;

// ------------------------------------------------------------------ helpers
std::string strip_slash(std::string u) {
    while (!u.empty() && u.back() == '/') u.pop_back();
    return u;
}

// Strings chosen by other users / the server: never print control characters.
std::string printable(const nlohmann::json& v) {
    std::string out;
    for (char c : v.get<std::string>()) {
        unsigned char u = static_cast<unsigned char>(c);
        if (u >= 0x20 && u != 0x7f) out += c;
    }
    return out;
}

std::string read_password(const std::string& prompt) {
    // Non-interactive mode for scripts/tests.
    if (const char* env = std::getenv("SN_PASSWORD"); env) return env;
    std::cerr << prompt << std::flush;
    termios old{};
    bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        termios noecho = old;
        noecho.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }
    std::string pw;
    std::getline(std::cin, pw);
    if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &old);
    std::cerr << "\n";
    return pw;
}

Bytes read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + p.string());
    return Bytes(std::istreambuf_iterator<char>(f), {});
}

void write_file_private(const fs::path& p, const Bytes& data) {
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw std::runtime_error("cannot create " + p.string() + " (already exists?)");
    ssize_t w = data.empty() ? 0 : ::write(fd, data.data(), data.size());
    ::close(fd);
    if (w != static_cast<ssize_t>(data.size())) throw std::runtime_error("short write: " + p.string());
}

std::string fmt_time(int64_t t) {
    std::time_t tt = static_cast<std::time_t>(t);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", std::localtime(&tt));
    return buf;
}

Session require_session() {
    auto s = load_session();
    if (!s) throw std::runtime_error("not logged in (run: sn_client login <username>)");
    if (s->expires_at <= std::time(nullptr))
        throw std::runtime_error("session expired, please login again");
    // The token and keys belong to one server; never silently use another.
    if (!g_server_flag.empty() && strip_slash(g_server_flag) != strip_slash(s->server))
        throw std::runtime_error("logged in to " + s->server + ", not " + g_server_flag + " (login again)");
    return *s;
}

Bytes session_enc_key(const Session& s) { return crypto::b64_decode(s.enc_key); }

std::string note_id_arg(const std::string& v) {
    if (!protocol::valid_note_id(v)) throw std::runtime_error("invalid note id (expected 32 hex chars)");
    return v;
}
std::string token_arg(const std::string& v) {
    if (!protocol::valid_share_token(v)) throw std::runtime_error("invalid share token");
    return v;
}

// Fetch an own note and decrypt it (wrapped note key -> note key -> plaintext).
struct Plain {
    std::string filename;
    Bytes data;
};
Plain fetch_and_decrypt(const Api& api, const Session& s, const std::string& id) {
    json n = api.get("/api/notes/" + id);
    Bytes enc_key = session_enc_key(s);
    Bytes note_key = crypto::aes_gcm_decrypt(enc_key, crypto::b64_decode(n.at("wrapped_key").get<std::string>()),
                                             protocol::aad_note_key(id));
    Plain p{n.at("filename").get<std::string>(),
            crypto::aes_gcm_decrypt(note_key, crypto::b64_decode(n.at("blob").get<std::string>()),
                                    protocol::aad_note(id))};
    crypto::secure_zero(note_key);
    crypto::secure_zero(enc_key);
    return p;
}

// Simple option parser: positional args + "--key value" flags.
struct Args {
    std::vector<std::string> pos;
    std::map<std::string, std::string> opt;
    std::string get(const std::string& k, const std::string& def = "") const {
        auto it = opt.find(k);
        return it == opt.end() ? def : it->second;
    }
    const std::string& at(size_t i, const char* what) const {
        if (i >= pos.size()) throw UsageError(std::string("missing argument: ") + what);
        return pos[i];
    }
};

// ------------------------------------------------ recipient key pinning (TOFU)
// The server hands out public keys, so it could substitute its own. The first
// key seen for a user is remembered; a later change is refused.
fs::path known_keys_path() { return session_dir() / "known_keys.json"; }

json load_known_keys() {
    std::ifstream f(known_keys_path());
    if (!f) return json::object();
    // A damaged file must not silently disable pinning: let parse() throw.
    return json::parse(f);
}

void save_known_keys(const json& j) {
    fs::create_directories(session_dir());
    std::ofstream f(known_keys_path(), std::ios::trunc);
    f << j.dump(2);
    f.close();
    if (!f) throw std::runtime_error("cannot write " + known_keys_path().string());
    fs::permissions(known_keys_path(), fs::perms::owner_read | fs::perms::owner_write);
}

std::string pin_id(const Session& s, const std::string& user) { return strip_slash(s.server) + " " + user; }

// Fetch a user's public key and check it against --fingerprint and the pin.
Bytes recipient_key(const Api& api, const Session& s, const std::string& user, const std::string& expected) {
    json pk = api.get("/api/users/" + user + "/pubkey");
    Bytes pub = crypto::b64_decode(pk.at("identity_pub").get<std::string>());
    const std::string fp = protocol::fingerprint(pub);
    json known = load_known_keys();
    const std::string key = pin_id(s, user);
    if (!expected.empty()) {
        if (expected != fp)
            throw std::runtime_error("fingerprint mismatch for " + user + ": server sent " + fp);
    } else if (known.contains(key) && known[key] != crypto::b64_encode(pub)) {
        throw std::runtime_error("PUBLIC KEY OF " + user + " HAS CHANGED (now " + fp +
                                 "). Possible man-in-the-middle. Verify it, then run: forget-key " + user);
    }
    const bool first = !known.contains(key);
    std::cerr << "recipient " << user << " fingerprint: " << fp
              << (expected.empty() && first ? "  (first use: verify out-of-band!)" : "") << "\n";
    known[key] = crypto::b64_encode(pub);
    save_known_keys(known);
    return pub;
}

// Unwrap our identity private key and make sure it matches the public key
// the server claims is ours.
Bytes unwrap_identity(const Bytes& enc_key, const std::string& user, const std::string& wrapped,
                      const std::string& pub) {
    Bytes priv = crypto::aes_gcm_decrypt(enc_key, crypto::b64_decode(wrapped), protocol::aad_identity(user));
    if (crypto::x25519_public(priv) != crypto::b64_decode(pub))
        throw std::runtime_error("server returned a public key that does not match your private key");
    return priv;
}

// ----------------------------------------------------------------- commands
void cmd_register(const std::string& server, const Args& a) {
    const std::string user = a.at(0, "username");
    if (!protocol::valid_username(user)) throw std::runtime_error("username must match [A-Za-z0-9_]{3,32}");
    std::string pw = read_password("Password: ");
    if (!std::getenv("SN_PASSWORD") && read_password("Confirm password: ") != pw)
        throw std::runtime_error("passwords do not match");
    if (pw.size() < 8) throw std::runtime_error("password must be at least 8 characters");

    protocol::UserKeys keys = protocol::derive_user_keys(user, pw);
    crypto::secure_zero(pw);
    crypto::X25519KeyPair id = crypto::x25519_generate();
    Bytes wrapped = crypto::aes_gcm_encrypt(keys.enc_key, id.priv, protocol::aad_identity(user));

    Api(server).post("/api/register", json{{"username", user},
                                           {"auth_key", crypto::b64_encode(keys.auth_key)},
                                           {"identity_pub", crypto::b64_encode(id.pub)},
                                           {"identity_wrapped", crypto::b64_encode(wrapped)}});
    crypto::secure_zero(id.priv);
    keys.wipe();
    std::cout << "Registered " << user << " (identity fingerprint " << protocol::fingerprint(id.pub) << ")\n";
}

void cmd_login(const std::string& server, const Args& a) {
    const std::string user = a.at(0, "username");
    std::string pw = read_password("Password: ");
    protocol::UserKeys keys = protocol::derive_user_keys(user, pw);
    crypto::secure_zero(pw);

    json r = Api(server).post("/api/login", json{{"username", user}, {"auth_key", crypto::b64_encode(keys.auth_key)}});

    // Sanity check: we must be able to unwrap our identity key.
    Bytes priv = unwrap_identity(keys.enc_key, user, r.at("identity_wrapped").get<std::string>(),
                                 r.at("identity_pub").get<std::string>());
    crypto::secure_zero(priv);

    Session s{server, user, r.at("token").get<std::string>(), r.at("expires_at").get<int64_t>(),
              crypto::b64_encode(keys.enc_key), r.at("identity_pub").get<std::string>(),
              r.at("identity_wrapped").get<std::string>()};
    keys.wipe();
    save_session(s);
    std::cout << "Logged in as " << user << " (session valid until " << fmt_time(s.expires_at) << ")\n";
}

void cmd_logout() {
    clear_session();
    std::cout << "Logged out.\n";
}

void cmd_whoami() {
    Session s = require_session();
    std::cout << s.username << " @ " << s.server << "\n"
              << "identity fingerprint: " << protocol::fingerprint(crypto::b64_decode(s.identity_pub)) << "\n";
}

void cmd_upload(const Args& a) {
    Session s = require_session();
    const fs::path path = a.at(0, "file");
    std::error_code ec;
    if (auto size = fs::file_size(path, ec); !ec && size > kMaxFileSize)
        throw std::runtime_error("file too large (limit is 23 MiB)");
    Bytes data = read_file(path);

    const std::string id = crypto::hex_encode(crypto::random_bytes(16));
    Bytes note_key = crypto::random_bytes(crypto::kKeySize);  // one fresh key per note
    Bytes enc_key = session_enc_key(s);
    Bytes blob = crypto::aes_gcm_encrypt(note_key, data, protocol::aad_note(id));
    Bytes wrapped = crypto::aes_gcm_encrypt(enc_key, note_key, protocol::aad_note_key(id));
    crypto::secure_zero(note_key);
    crypto::secure_zero(enc_key);
    crypto::secure_zero(data);

    Api(s.server, s.token).post("/api/notes", json{{"id", id},
                                                   {"filename", path.filename().string()},
                                                   {"blob", crypto::b64_encode(blob)},
                                                   {"wrapped_key", crypto::b64_encode(wrapped)}});
    std::cout << "Uploaded " << path.filename().string() << " as note " << id << "\n";
}

void cmd_list() {
    Session s = require_session();
    json r = Api(s.server, s.token).get("/api/notes");
    if (r["notes"].empty()) {
        std::cout << "(no notes)\n";
        return;
    }
    std::cout << std::left << std::setw(34) << "ID" << std::setw(10) << "SIZE" << std::setw(21) << "CREATED"
              << std::setw(8) << "SHARES" << "FILENAME\n";
    for (const auto& n : r["notes"])
        std::cout << std::setw(34) << n["id"].get<std::string>() << std::setw(10) << n["size"].get<int64_t>()
                  << std::setw(21) << fmt_time(n["created_at"].get<int64_t>()) << std::setw(8)
                  << n["active_shares"].get<int64_t>() << printable(n["filename"]) << "\n";
}

void cmd_download(const Args& a) {
    Session s = require_session();
    const std::string id = note_id_arg(a.at(0, "note id"));
    Plain p = fetch_and_decrypt(Api(s.server, s.token), s, id);
    fs::path out = a.pos.size() > 1 ? fs::path(a.pos[1]) : fs::path(protocol::sanitize_filename(p.filename));
    write_file_private(out, p.data);
    crypto::secure_zero(p.data);
    std::cout << "Decrypted note " << id << " -> " << out.string() << "\n";
}

void cmd_delete(const Args& a) {
    Session s = require_session();
    const std::string id = note_id_arg(a.at(0, "note id"));
    Api(s.server, s.token).del("/api/notes/" + id);
    std::cout << "Deleted note " << id << " (and all its shares)\n";
}

// Digits only: "10abc", "-1" or "1e3" are errors, not silently truncated.
int64_t parse_number(const Args& a, const std::string& name, const std::string& def, int64_t min) {
    const std::string v = a.get(name, def);
    int64_t n = 0;
    auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (ec != std::errc() || end != v.data() + v.size() || n < min)
        throw UsageError("--" + name + " must be an integer >= " + std::to_string(min));
    return n;
}
int64_t parse_ttl(const Args& a) { return parse_number(a, "ttl", "3600", 1); }
int64_t parse_max_views(const Args& a) { return parse_number(a, "max-views", "0", 0); }

// Link share: fresh random key, ciphertext on the server, key in the URL
// fragment (#k=...). Browsers/HTTP clients never send the fragment to the server.
void cmd_share_link(const Args& a) {
    Session s = require_session();
    Api api(s.server, s.token);
    const std::string id = note_id_arg(a.at(0, "note id"));
    Plain p = fetch_and_decrypt(api, s, id);

    Bytes share_key = crypto::random_bytes(crypto::kKeySize);
    Bytes blob = crypto::aes_gcm_encrypt(share_key, p.data, protocol::aad_share(id));
    crypto::secure_zero(p.data);

    json r = api.post("/api/notes/" + id + "/shares", json{{"type", "link"},
                                                          {"expires_in", parse_ttl(a)},
                                                          {"max_views", parse_max_views(a)},
                                                          {"blob", crypto::b64_encode(blob)}});
    std::cout << s.server << "/s/" << r["token"].get<std::string>() << "#k=" << crypto::b64url_encode(share_key)
              << "\n";
    std::cerr << "expires at " << fmt_time(r["expires_at"].get<int64_t>()) << "\n";
    crypto::secure_zero(share_key);
}

// User share (end-to-end): ephemeral X25519 + recipient's identity key -> HKDF
// -> one-time session key. Ephemeral private key and session key are wiped
// right after use.
void cmd_share_user(const Args& a) {
    Session s = require_session();
    Api api(s.server, s.token);
    const std::string id = note_id_arg(a.at(0, "note id"));
    const std::string recipient = a.at(1, "recipient");
    if (!protocol::valid_username(recipient)) throw std::runtime_error("invalid recipient username");

    const int64_t ttl = parse_ttl(a), max_views = parse_max_views(a);
    Bytes rpub = recipient_key(api, s, recipient, a.get("fingerprint"));

    Plain p = fetch_and_decrypt(api, s, id);
    crypto::X25519KeyPair eph = crypto::x25519_generate();
    Bytes dh = crypto::x25519_shared_secret(eph.priv, rpub);
    Bytes session_key = protocol::derive_share_key(dh, eph.pub, rpub, id);
    Bytes blob = crypto::aes_gcm_encrypt(session_key, p.data, protocol::aad_share(id));
    crypto::secure_zero(eph.priv);
    crypto::secure_zero(dh);
    crypto::secure_zero(session_key);
    crypto::secure_zero(p.data);

    json r = api.post("/api/notes/" + id + "/shares", json{{"type", "user"},
                                                          {"recipient", recipient},
                                                          {"eph_pub", crypto::b64_encode(eph.pub)},
                                                          {"expires_in", ttl},
                                                          {"max_views", max_views},
                                                          {"blob", crypto::b64_encode(blob)}});
    std::cout << r["token"].get<std::string>() << "\n";
    std::cerr << "shared with " << recipient << ", expires at " << fmt_time(r["expires_at"].get<int64_t>()) << "\n";
}

void cmd_shares() {
    Session s = require_session();
    json r = Api(s.server, s.token).get("/api/shares");
    auto views = [](const json& e) {
        int64_t mv = e["max_views"].get<int64_t>();
        return std::to_string(e["views"].get<int64_t>()) + "/" + (mv ? std::to_string(mv) : "inf");
    };
    std::cout << "== Shared by me ==\n";
    for (const auto& e : r["owned"])
        std::cout << e["token"].get<std::string>() << "  " << e["type"].get<std::string>()
                  << (e["type"] == "user" ? " -> " + printable(e["recipient"]) : "") << "  "
                  << printable(e["filename"]) << "  views " << views(e) << "  until "
                  << fmt_time(e["expires_at"].get<int64_t>()) << "\n";
    std::cout << "== Shared with me ==\n";
    for (const auto& e : r["received"])
        std::cout << e["token"].get<std::string>() << "  from " << printable(e["from"]) << "  "
                  << printable(e["filename"]) << "  until " << fmt_time(e["expires_at"].get<int64_t>())
                  << "\n";
}

void cmd_unshare(const Args& a) {
    Session s = require_session();
    const std::string token = token_arg(a.at(0, "share token"));
    Api(s.server, s.token).del("/api/shares/" + token);
    std::cout << "Revoked share " << token << "\n";
}

void cmd_fingerprint(const Args& a) {
    Session s = require_session();
    const std::string user = a.at(0, "username");
    if (!protocol::valid_username(user)) throw std::runtime_error("invalid username");
    json pk = Api(s.server, s.token).get("/api/users/" + user + "/pubkey");
    std::cout << protocol::fingerprint(crypto::b64_decode(pk.at("identity_pub").get<std::string>())) << "\n";
}

void cmd_forget_key(const Args& a) {
    Session s = require_session();
    const std::string user = a.at(0, "username");
    json known = load_known_keys();
    if (!known.erase(pin_id(s, user))) throw std::runtime_error("no pinned key for " + user);
    save_known_keys(known);
    std::cout << "Forgot pinned key of " << user << "\n";
}

// open <url>: http://host:port/s/<token>#k=<key>
void cmd_open(const Args& a) {
    const std::string url = a.at(0, "url");
    auto hash = url.find("#k=");
    auto spos = url.find("/s/");
    if (hash == std::string::npos || spos == std::string::npos || spos > hash)
        throw std::runtime_error("malformed share URL");
    const std::string base = url.substr(0, spos);
    const std::string token = url.substr(spos + 3, hash - spos - 3);
    if (!protocol::valid_share_token(token)) throw std::runtime_error("malformed share token");
    Bytes key = crypto::b64url_decode(url.substr(hash + 3));

    json r = Api(base).get("/api/s/" + token);  // the fragment (key) is NOT sent
    const std::string note_id = r.at("note_id").get<std::string>();
    Bytes pt = crypto::aes_gcm_decrypt(key, crypto::b64_decode(r.at("blob").get<std::string>()),
                                       protocol::aad_share(note_id));
    crypto::secure_zero(key);
    fs::path out = a.pos.size() > 1 ? fs::path(a.pos[1])
                                    : fs::path(protocol::sanitize_filename(r.at("filename").get<std::string>()));
    write_file_private(out, pt);
    crypto::secure_zero(pt);
    std::cout << "Decrypted shared note -> " << out.string() << "\n";
}

void cmd_receive(const Args& a) {
    Session s = require_session();
    const std::string token = token_arg(a.at(0, "share token"));
    json r = Api(s.server, s.token).get("/api/s/" + token);
    if (r.at("type") != "user") throw std::runtime_error("not a user share; use `open <url>`");
    const std::string note_id = r.at("note_id").get<std::string>();

    Bytes enc_key = session_enc_key(s);
    Bytes priv = unwrap_identity(enc_key, s.username, s.identity_wrapped, s.identity_pub);
    Bytes my_pub = crypto::b64_decode(s.identity_pub);
    Bytes eph_pub = crypto::b64_decode(r.at("eph_pub").get<std::string>());
    Bytes dh = crypto::x25519_shared_secret(priv, eph_pub);
    Bytes session_key = protocol::derive_share_key(dh, eph_pub, my_pub, note_id);
    crypto::secure_zero(priv);
    crypto::secure_zero(enc_key);
    crypto::secure_zero(dh);

    Bytes pt = crypto::aes_gcm_decrypt(session_key, crypto::b64_decode(r.at("blob").get<std::string>()),
                                       protocol::aad_share(note_id));
    crypto::secure_zero(session_key);
    fs::path out = a.pos.size() > 1 ? fs::path(a.pos[1])
                                    : fs::path(protocol::sanitize_filename(r.at("filename").get<std::string>()));
    write_file_private(out, pt);
    crypto::secure_zero(pt);
    std::cout << "Received note from " << printable(r["owner"]) << " -> " << out.string() << "\n";
}

void usage() {
    std::cerr <<
        R"(usage: sn_client [--server https://HOST:PORT] [--ca CA.crt] <command> [args]

  register <username>                       create account (+ X25519 identity key)
  login <username>                          start a session
  logout                                    forget the local session
  whoami                                    show user + identity fingerprint

  upload <file>                             encrypt file locally and upload
  list                                      list my notes
  download <note_id> [out]                  download + decrypt my note
  delete <note_id>                          delete note and all its shares

  share-link <note_id> [--ttl S] [--max-views N]          temporary URL (key in #fragment)
  share-user <note_id> <user> [--ttl S] [--max-views N] [--fingerprint FP]
                                            end-to-end share (X25519)
  fingerprint <user>                        show a user's key fingerprint
  forget-key <user>                         drop the pinned key of a user
  shares                                    list my shares / shares sent to me
  unshare <token>                           revoke a share
  open <url> [out]                          open a link share (no login needed)
  receive <token> [out]                     open a share sent to me

Password is read from the terminal, or from $SN_PASSWORD (testing only).
Server certificate is verified against --ca, $SN_CA_CERT, ~/.securenotes/ca.crt
or the system trust store (in that order).
)";
}

}  // namespace

int main(int argc, char** argv) {
    struct Command {
        size_t max_pos;
        std::set<std::string> options;
    };
    const std::set<std::string> share_opts{"ttl", "max-views"};
    const std::map<std::string, Command> commands{
        {"register", {1, {}}},   {"login", {1, {}}},       {"logout", {0, {}}},
        {"whoami", {0, {}}},     {"upload", {1, {}}},      {"list", {0, {}}},
        {"download", {2, {}}},   {"delete", {1, {}}},      {"share-link", {1, share_opts}},
        {"share-user", {2, {"ttl", "max-views", "fingerprint"}}},
        {"shares", {0, {}}},     {"unshare", {1, {}}},     {"open", {2, {}}},
        {"receive", {2, {}}},    {"fingerprint", {1, {}}}, {"forget-key", {1, {}}},
    };

    std::string cmd;
    Args args;
    try {
        for (int i = 1; i < argc; ++i) {
            std::string t = argv[i];
            if (t == "--help" || t == "-h" || (cmd.empty() && t == "help")) {
                usage();
                return 0;
            }
            if (t.rfind("--", 0) == 0 && t.size() > 2) {
                if (i + 1 >= argc) throw UsageError("missing value for " + t);
                std::string v = argv[++i];
                if (t == "--server") g_server_flag = v;
                else if (t == "--ca") setenv("SN_CA_CERT", v.c_str(), 1);
                else if (!args.opt.emplace(t.substr(2), v).second) throw UsageError("duplicate option " + t);
            } else if (cmd.empty()) {
                cmd = t;
            } else {
                args.pos.push_back(t);
            }
        }
        auto spec = commands.find(cmd);
        if (spec == commands.end()) {
            usage();
            return cmd.empty() ? 0 : 2;
        }
        // A mistyped option (--max-view) must not silently create an unlimited share.
        for (const auto& [name, _] : args.opt)
            if (!spec->second.options.count(name)) throw UsageError("unknown option --" + name + " for " + cmd);
        if (args.pos.size() > spec->second.max_pos) throw UsageError("too many arguments for " + cmd);
        if (cmd == "share-link" || cmd == "share-user") {
            parse_ttl(args);  // fail before anything is downloaded
            parse_max_views(args);
        }

        std::string server = g_server_flag;
        if (server.empty()) {
            auto s = load_session();
            server = s ? s->server : kDefaultServer;
        }

        if (cmd == "register") cmd_register(server, args);
        else if (cmd == "login") cmd_login(server, args);
        else if (cmd == "logout") cmd_logout();
        else if (cmd == "whoami") cmd_whoami();
        else if (cmd == "upload") cmd_upload(args);
        else if (cmd == "list") cmd_list();
        else if (cmd == "download") cmd_download(args);
        else if (cmd == "delete") cmd_delete(args);
        else if (cmd == "share-link") cmd_share_link(args);
        else if (cmd == "share-user") cmd_share_user(args);
        else if (cmd == "shares") cmd_shares();
        else if (cmd == "unshare") cmd_unshare(args);
        else if (cmd == "open") cmd_open(args);
        else if (cmd == "receive") cmd_receive(args);
        else if (cmd == "fingerprint") cmd_fingerprint(args);
        else cmd_forget_key(args);
    } catch (const UsageError& e) {
        std::cerr << "error: " << e.what() << "\n";
        usage();
        return 2;
    } catch (const ApiError& e) {
        std::cerr << "error: " << e.what() << (e.status ? " (HTTP " + std::to_string(e.status) + ")" : "") << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
