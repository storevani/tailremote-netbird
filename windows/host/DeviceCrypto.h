#pragma once

#include "DeviceGrants.h"

namespace tv::device_grants {

// Windows CNG (BCrypt) implementations for Registry. Both fail closed: the
// digest returns all-zero bytes only alongside ok == false, and Registry
// rejects every request when the RNG reports failure.
Bytes32 sha256(std::span<const std::uint8_t> data, bool* ok = nullptr);
bool systemRandom(std::span<std::uint8_t> out);

// Registry backed by SHA-256 and the system-preferred RNG. A digest failure
// is mapped to a random value so it can never match a stored digest; if the
// RNG fails too, the process aborts.
Registry makeSystemRegistry();

} // namespace tv::device_grants
