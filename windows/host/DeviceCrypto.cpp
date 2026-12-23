#include "DeviceCrypto.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <cstdlib>
#include <limits>

namespace tv::device_grants {

namespace {
BCRYPT_ALG_HANDLE sha256Provider() {
    // Opened once and kept for the process lifetime (thread-safe static init).
    static const BCRYPT_ALG_HANDLE provider = [] {
        BCRYPT_ALG_HANDLE h = nullptr;
        return BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 ? h : nullptr;
    }();
    return provider;
}
} // namespace

Bytes32 sha256(std::span<const std::uint8_t> data, bool* ok) {
    Bytes32 out{};
    bool success = false;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (const auto alg = sha256Provider(); alg && data.size() <= (std::numeric_limits<ULONG>::max)() &&
        BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        success = BCryptHashData(hash, const_cast<PUCHAR>(reinterpret_cast<const UCHAR*>(data.data())),
                                 static_cast<ULONG>(data.size()), 0) >= 0 &&
                  BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0) >= 0;
        BCryptDestroyHash(hash);
    }
    if (!success) out.fill(0);
    if (ok) *ok = success;
    return out;
}

bool systemRandom(std::span<std::uint8_t> out) {
    if (out.size() > (std::numeric_limits<ULONG>::max)()) return false;
    return BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
}

Registry makeSystemRegistry() {
    return Registry(
        [](std::span<const std::uint8_t> data) {
            bool ok = false;
            Bytes32 d = sha256(data, &ok);
            // A random value can never match a stored SHA-256 digest; if even the
            // RNG fails, stop rather than return a predictable value.
            if (!ok && !systemRandom(d)) std::abort();
            return d;
        },
        systemRandom);
}

} // namespace tv::device_grants
