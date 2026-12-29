// Unit tests for the crypto layer, key derivation, E2E key exchange and JWT.
// Build & run: (cd ../project_02_source && make unit)
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "common/crypto.hpp"
#include "common/jwt.hpp"
#include "common/protocol.hpp"

using namespace sn;
using crypto::Bytes;

static int g_failed = 0, g_passed = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (cond) ++g_passed;                                                    \
        else { ++g_failed; std::printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
    } while (0)

static bool throws(const std::function<void()>& f) {
    try { f(); } catch (const std::exception&) { return true; }
    return false;
}

static void test(const char* name, const std::function<void()>& body) {
    int before = g_failed;
    try { body(); } catch (const std::exception& e) { ++g_failed; std::printf("  EXCEPTION %s\n", e.what()); }
    std::printf("[%s] %s\n", g_failed == before ? " OK " : "FAIL", name);
}

static Bytes from_hex(const std::string& h) {
    Bytes out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(h.substr(i, 2), nullptr, 16)));
    return out;
}

int main() {
    // ------------------------------------------------------------ encodings
    test("base64 / base64url round-trip (all lengths 0..64)", [] {
        for (size_t n = 0; n <= 64; ++n) {
            Bytes b = crypto::random_bytes(n);
            CHECK(crypto::b64_decode(crypto::b64_encode(b)) == b);
            CHECK(crypto::b64url_decode(crypto::b64url_encode(b)) == b);
        }
        CHECK(crypto::b64_encode(crypto::to_bytes("foobar")) == "Zm9vYmFy");
        CHECK(crypto::b64_encode(crypto::to_bytes("fo")) == "Zm8=");
        CHECK(throws([] { crypto::b64_decode("Zm9v!"); }));
    });

    // ------------------------------------------------------- known answers
    test("SHA-256 / HMAC-SHA256 known-answer vectors", [] {
        CHECK(crypto::hex_encode(crypto::sha256(crypto::to_bytes("abc"))) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        // RFC 4231 test case 2
        CHECK(crypto::hex_encode(crypto::hmac_sha256(crypto::to_bytes("Jefe"), "what do ya want for nothing?")) ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    });

    // ---------------------------------------------------------- AES-GCM
    test("AES-256-GCM encrypt/decrypt round-trip", [] {
        Bytes key = crypto::random_bytes(32);
        for (size_t n : {0, 1, 15, 16, 17, 1000, 100000}) {
            Bytes pt = crypto::random_bytes(n);
            Bytes ct = crypto::aes_gcm_encrypt(key, pt, "ctx");
            CHECK(ct.size() == pt.size() + 1 + 12 + 16);
            CHECK(crypto::aes_gcm_decrypt(key, ct, "ctx") == pt);
        }
    });

    test("AES-256-GCM: same plaintext -> different ciphertext (random nonce)", [] {
        Bytes key = crypto::random_bytes(32), pt = crypto::to_bytes("hello");
        CHECK(crypto::aes_gcm_encrypt(key, pt, "") != crypto::aes_gcm_encrypt(key, pt, ""));
    });

    test("AES-256-GCM rejects wrong key / tampering / wrong AAD / truncation", [] {
        Bytes key = crypto::random_bytes(32);
        Bytes ct = crypto::aes_gcm_encrypt(key, crypto::to_bytes("secret note"), protocol::aad_note("a"));
        CHECK(throws([&] { crypto::aes_gcm_decrypt(crypto::random_bytes(32), ct, protocol::aad_note("a")); }));
        CHECK(throws([&] { crypto::aes_gcm_decrypt(key, ct, protocol::aad_note("b")); }));
        for (size_t i : {size_t(0), size_t(5), ct.size() / 2, ct.size() - 1}) {
            Bytes bad = ct;
            bad[i] ^= 0x01;
            CHECK(throws([&] { crypto::aes_gcm_decrypt(key, bad, protocol::aad_note("a")); }));
        }
        Bytes shortb(ct.begin(), ct.begin() + 20);
        CHECK(throws([&] { crypto::aes_gcm_decrypt(key, shortb, protocol::aad_note("a")); }));
        CHECK(throws([&] { crypto::aes_gcm_encrypt(Bytes(16), Bytes(), ""); }));  // AES-128 key refused
    });

    // ------------------------------------------------------ password KDFs
    test("Client key derivation: deterministic, auth_key != enc_key", [] {
        auto k1 = protocol::derive_user_keys("alice", "correct horse");
        auto k2 = protocol::derive_user_keys("alice", "correct horse");
        auto k3 = protocol::derive_user_keys("alice", "wrong horse");
        auto k4 = protocol::derive_user_keys("bob", "correct horse");
        CHECK(k1.auth_key == k2.auth_key && k1.enc_key == k2.enc_key);
        CHECK(k1.auth_key != k1.enc_key);
        CHECK(k1.auth_key != k3.auth_key);
        CHECK(k1.auth_key != k4.auth_key);  // per-user salt
        CHECK(k1.auth_key.size() == 32 && k1.enc_key.size() == 32);
    });

    test("Server Argon2id: salt and pepper change the hash", [] {
        Bytes pw = crypto::random_bytes(32), s1 = crypto::random_bytes(16), s2 = crypto::random_bytes(16);
        Bytes pep = crypto::random_bytes(32);
        auto p = protocol::kServerArgon2;
        Bytes h = crypto::argon2id(pw, s1, pep, p, 32);
        CHECK(h == crypto::argon2id(pw, s1, pep, p, 32));
        CHECK(h != crypto::argon2id(pw, s2, pep, p, 32));
        CHECK(h != crypto::argon2id(pw, s1, crypto::random_bytes(32), p, 32));
        CHECK(h != crypto::argon2id(pw, s1, {}, p, 32));
    });

    // ------------------------------------------- E2E: Diffie-Hellman X25519
    test("X25519: both sides derive the same shared secret", [] {
        auto a = crypto::x25519_generate(), b = crypto::x25519_generate();
        CHECK(crypto::x25519_shared_secret(a.priv, b.pub) == crypto::x25519_shared_secret(b.priv, a.pub));
        auto c = crypto::x25519_generate();
        CHECK(crypto::x25519_shared_secret(a.priv, b.pub) != crypto::x25519_shared_secret(a.priv, c.pub));
    });

    test("X25519 rejects low-order public key (all zeros)", [] {
        auto a = crypto::x25519_generate();
        CHECK(throws([&] { crypto::x25519_shared_secret(a.priv, Bytes(32, 0)); }));
    });

    test("E2E share flow: sender (ephemeral) -> recipient (identity)", [] {
        const std::string note_id = crypto::hex_encode(crypto::random_bytes(16));
        auto bob = crypto::x25519_generate();
        Bytes msg = crypto::to_bytes("meet at 10pm");

        // sender
        auto eph = crypto::x25519_generate();
        Bytes k_send = protocol::derive_share_key(crypto::x25519_shared_secret(eph.priv, bob.pub), eph.pub,
                                                  bob.pub, note_id);
        Bytes ct = crypto::aes_gcm_encrypt(k_send, msg, protocol::aad_share(note_id));
        crypto::secure_zero(eph.priv);
        CHECK(eph.priv == Bytes(32, 0));  // ephemeral key destroyed

        // recipient
        Bytes k_recv = protocol::derive_share_key(crypto::x25519_shared_secret(bob.priv, eph.pub), eph.pub,
                                                  bob.pub, note_id);
        CHECK(k_send == k_recv);
        CHECK(crypto::aes_gcm_decrypt(k_recv, ct, protocol::aad_share(note_id)) == msg);

        // a third party (eve) cannot derive the session key
        auto eve = crypto::x25519_generate();
        Bytes k_eve = protocol::derive_share_key(crypto::x25519_shared_secret(eve.priv, eph.pub), eph.pub,
                                                 bob.pub, note_id);
        CHECK(throws([&] { crypto::aes_gcm_decrypt(k_eve, ct, protocol::aad_share(note_id)); }));

        // every share uses a fresh session key
        auto eph2 = crypto::x25519_generate();
        Bytes k2 = protocol::derive_share_key(crypto::x25519_shared_secret(eph2.priv, bob.pub), eph2.pub,
                                              bob.pub, note_id);
        CHECK(k2 != k_send);
    });

    // ------------------------------------------- known-answer tests for E2E
    test("X25519: RFC 7748 section 6.1 vector", [] {
        auto a = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        auto b = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        auto A = from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        auto B = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        auto k = from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        CHECK(crypto::x25519_public(a) == A);
        CHECK(crypto::x25519_public(b) == B);
        CHECK(crypto::x25519_shared_secret(a, B) == k);
        CHECK(crypto::x25519_shared_secret(b, A) == k);
    });

    test("HKDF-SHA256: RFC 5869 test case 1", [] {
        auto info = from_hex("f0f1f2f3f4f5f6f7f8f9");
        auto okm = crypto::hkdf_sha256(
            Bytes(22, 0x0b), from_hex("000102030405060708090a0b0c"),
            std::string(info.begin(), info.end()), 42);
        CHECK(okm == from_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                              "34007208d5b887185865"));
    });

    // --------------------------------------------------------------- JWT
    test("JWT: valid token accepted, claims preserved", [] {
        Bytes key = crypto::random_bytes(32);
        std::string t = jwt::sign(key, {{"sub", "alice"}, {"exp", 2000}});
        auto c = jwt::verify(key, t, 1000);
        CHECK(c.has_value() && (*c)["sub"] == "alice");
    });

    test("JWT: expired / wrong key / tampered / alg=none rejected", [] {
        Bytes key = crypto::random_bytes(32);
        std::string t = jwt::sign(key, {{"sub", "alice"}, {"exp", 2000}});
        CHECK(!jwt::verify(key, t, 2000).has_value());            // exp reached
        CHECK(!jwt::verify(crypto::random_bytes(32), t, 1000));  // other key

        // change the payload to sub=admin while keeping the signature
        auto d1 = t.find('.'), d2 = t.rfind('.');
        std::string forged = t.substr(0, d1 + 1) +
                             crypto::b64url_encode(crypto::to_bytes(R"({"sub":"admin","exp":2000})")) + t.substr(d2);
        CHECK(!jwt::verify(key, forged, 1000));

        std::string none = crypto::b64url_encode(crypto::to_bytes(R"({"alg":"none","typ":"JWT"})")) + "." +
                           crypto::b64url_encode(crypto::to_bytes(R"({"sub":"alice","exp":2000})")) + ".";
        CHECK(!jwt::verify(key, none, 1000));
        CHECK(!jwt::verify(key, "garbage", 1000));
        CHECK(!jwt::verify(key, "a.b.c.d", 1000));
    });

    // --------------------------------------------------------- validation
    test("Input validation helpers", [] {
        CHECK(protocol::valid_username("alice_01"));
        CHECK(!protocol::valid_username("al"));
        CHECK(!protocol::valid_username("../etc"));
        CHECK(protocol::valid_note_id(crypto::hex_encode(crypto::random_bytes(16))));
        CHECK(!protocol::valid_note_id("../../../etc/passwd"));
        CHECK(protocol::valid_share_token(crypto::b64url_encode(crypto::random_bytes(32))));
        CHECK(protocol::sanitize_filename("../../etc/passwd") == "passwd");
        CHECK(protocol::sanitize_filename("..") == "note.bin");
    });

    std::printf("\n%d checks passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
