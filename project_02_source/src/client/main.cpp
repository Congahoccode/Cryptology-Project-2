// SecureNotes CLI client. All encryption/decryption happens here; the server
// only ever receives ciphertext, wrapped keys and public keys.
#include <termios.h>
#include <unistd.h>
#include <fcntl.h>

#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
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

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// ------------------------------------------------------------------ helpers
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
    Bytes priv = crypto::aes_gcm_decrypt(keys.enc_key,
                                         crypto::b64_decode(r.at("identity_wrapped").get<std::string>()),
                                         protocol::aad_identity(user));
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
                  << n["active_shares"].get<int64_t>() << n["filename"].get<std::string>() << "\n";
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

int64_t parse_ttl(const Args& a) { return std::stoll(a.get("ttl", "3600")); }
int64_t parse_max_views(const Args& a) { return std::stoll(a.get("max-views", "0")); }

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

    json pk = api.get("/api/users/" + recipient + "/pubkey");
    Bytes rpub = crypto::b64_decode(pk.at("identity_pub").get<std::string>());
    std::cerr << "recipient " << recipient << " fingerprint: " << protocol::fingerprint(rpub)
              << "  (verify out-of-band!)\n";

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
                                                          {"expires_in", parse_ttl(a)},
                                                          {"max_views", parse_max_views(a)},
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
                  << (e["type"] == "user" ? " -> " + e["recipient"].get<std::string>() : "") << "  "
                  << e["filename"].get<std::string>() << "  views " << views(e) << "  until "
                  << fmt_time(e["expires_at"].get<int64_t>()) << "\n";
    std::cout << "== Shared with me ==\n";
    for (const auto& e : r["received"])
        std::cout << e["token"].get<std::string>() << "  from " << e["from"].get<std::string>() << "  "
                  << e["filename"].get<std::string>() << "  until " << fmt_time(e["expires_at"].get<int64_t>())
                  << "\n";
}

void cmd_unshare(const Args& a) {
    Session s = require_session();
    const std::string token = token_arg(a.at(0, "share token"));
    Api(s.server, s.token).del("/api/shares/" + token);
    std::cout << "Revoked share " << token << "\n";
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
    Bytes priv = crypto::aes_gcm_decrypt(enc_key, crypto::b64_decode(s.identity_wrapped),
                                         protocol::aad_identity(s.username));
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
    std::cout << "Received note from " << r["owner"].get<std::string>() << " -> " << out.string() << "\n";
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
  share-user <note_id> <user> [--ttl S] [--max-views N]   end-to-end share (X25519)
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
    std::string server;
    std::string cmd;
    Args args;
    for (int i = 1; i < argc; ++i) {
        std::string t = argv[i];
        if (t.rfind("--", 0) == 0 && t.size() > 2) {
            if (i + 1 >= argc) { usage(); return 2; }
            std::string v = argv[++i];
            if (t == "--server") server = v;
            else if (t == "--ca") setenv("SN_CA_CERT", v.c_str(), 1);
            else args.opt[t.substr(2)] = v;
        } else if (cmd.empty()) {
            cmd = t;
        } else {
            args.pos.push_back(t);
        }
    }
    if (server.empty()) {
        auto s = load_session();
        server = s ? s->server : kDefaultServer;
    }

    try {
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
        else { usage(); return cmd.empty() || cmd == "help" ? 0 : 2; }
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
