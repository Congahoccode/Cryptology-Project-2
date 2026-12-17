// Minimal JWT (RFC 7519) with a single, fixed algorithm: HS256.
// The verifier refuses any other "alg" (incl. "none"), so alg-confusion
// attacks are not possible.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "common/crypto.hpp"

namespace sn::jwt {

std::string sign(const crypto::Bytes& secret, const nlohmann::json& claims);

// Returns the claims if signature is valid and `exp` > now; std::nullopt otherwise.
std::optional<nlohmann::json> verify(const crypto::Bytes& secret, const std::string& token,
                                     int64_t now);

}  // namespace sn::jwt
