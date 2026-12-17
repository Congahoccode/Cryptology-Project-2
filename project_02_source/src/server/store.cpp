#include "server/store.hpp"

#include <chrono>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace fs = std::filesystem;
using nlohmann::json;

namespace sn::server {

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

namespace {

void write_file_atomic(const fs::path& p, const std::string& data) {
    fs::path tmp = p;
    tmp += ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) throw std::runtime_error("cannot write " + tmp.string());
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
        if (!f) throw std::runtime_error("write failed: " + tmp.string());
    }
    fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    fs::rename(tmp, p);
}

crypto::Bytes read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("blob not found");
    return crypto::Bytes(std::istreambuf_iterator<char>(f), {});
}

}  // namespace

Store::Store(fs::path dir) : dir_(std::move(dir)) {
    fs::create_directories(dir_ / "blobs" / "notes");
    fs::create_directories(dir_ / "blobs" / "shares");
    fs::permissions(dir_, fs::perms::owner_all, fs::perm_options::replace);
}

void Store::load() {
    fs::path db = dir_ / "db.json";
    if (!fs::exists(db)) return;
    std::ifstream f(db);
    json j = json::parse(f);
    users = j.value("users", std::map<std::string, User>{});
    notes = j.value("notes", std::map<std::string, Note>{});
    shares = j.value("shares", std::map<std::string, Share>{});
}

void Store::save() {
    json j;
    j["users"] = users;
    j["notes"] = notes;
    j["shares"] = shares;
    write_file_atomic(dir_ / "db.json", j.dump(2));
}

void Store::write_note_blob(const std::string& id, const crypto::Bytes& d) {
    write_file_atomic(dir_ / "blobs" / "notes" / (id + ".bin"), std::string(d.begin(), d.end()));
}
crypto::Bytes Store::read_note_blob(const std::string& id) const {
    return read_file(dir_ / "blobs" / "notes" / (id + ".bin"));
}
void Store::write_share_blob(const std::string& t, const crypto::Bytes& d) {
    write_file_atomic(dir_ / "blobs" / "shares" / (t + ".bin"), std::string(d.begin(), d.end()));
}
crypto::Bytes Store::read_share_blob(const std::string& t) const {
    return read_file(dir_ / "blobs" / "shares" / (t + ".bin"));
}

void Store::remove_share(const std::string& token) {
    shares.erase(token);
    std::error_code ec;
    fs::remove(dir_ / "blobs" / "shares" / (token + ".bin"), ec);
}

void Store::remove_note(const std::string& id) {
    std::vector<std::string> doomed;
    for (const auto& [tok, s] : shares)
        if (s.note_id == id) doomed.push_back(tok);
    for (const auto& t : doomed) remove_share(t);
    notes.erase(id);
    std::error_code ec;
    fs::remove(dir_ / "blobs" / "notes" / (id + ".bin"), ec);
}

size_t Store::purge_expired(int64_t now) {
    std::vector<std::string> doomed;
    for (const auto& [tok, s] : shares) {
        bool expired = s.expires_at <= now;
        bool used_up = s.max_views > 0 && s.views >= s.max_views;
        if (expired || used_up) doomed.push_back(tok);
    }
    for (const auto& t : doomed) remove_share(t);
    return doomed.size();
}

}  // namespace sn::server
