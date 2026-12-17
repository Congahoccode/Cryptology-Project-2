#include "common/jwt.hpp"

namespace sn::jwt {

using crypto::Bytes;
using nlohmann::json;

namespace {
const char kHeader[] = R"({"alg":"HS256","typ":"JWT"})";
}

std::string sign(const Bytes& secret, const json& claims) {
    std::string signing_input = crypto::b64url_encode(crypto::to_bytes(kHeader)) + "." +
                                crypto::b64url_encode(crypto::to_bytes(claims.dump()));
    Bytes sig = crypto::hmac_sha256(secret, signing_input);
    return signing_input + "." + crypto::b64url_encode(sig);
}

std::optional<json> verify(const Bytes& secret, const std::string& token, int64_t now) {
    try {
        auto d1 = token.find('.');
        if (d1 == std::string::npos) return std::nullopt;
        auto d2 = token.find('.', d1 + 1);
        if (d2 == std::string::npos || token.find('.', d2 + 1) != std::string::npos)
            return std::nullopt;

        const std::string signing_input = token.substr(0, d2);
        const Bytes sig = crypto::b64url_decode(token.substr(d2 + 1));
        // verify the MAC before parsing anything attacker-controlled
        if (!crypto::ct_equal(sig, crypto::hmac_sha256(secret, signing_input))) return std::nullopt;

        Bytes hb = crypto::b64url_decode(token.substr(0, d1));
        json header = json::parse(std::string(hb.begin(), hb.end()));
        if (!header.is_object() || header.value("alg", "") != "HS256") return std::nullopt;

        Bytes pb = crypto::b64url_decode(token.substr(d1 + 1, d2 - d1 - 1));
        json claims = json::parse(std::string(pb.begin(), pb.end()));
        if (!claims.is_object() || !claims.contains("exp") || !claims["exp"].is_number_integer())
            return std::nullopt;
        if (claims["exp"].get<int64_t>() <= now) return std::nullopt;
        if (!claims.contains("sub") || !claims["sub"].is_string()) return std::nullopt;
        return claims;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

}  // namespace sn::jwt
