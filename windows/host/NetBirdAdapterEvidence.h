#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace tv::netbird_scope {

using Ipv4 = std::array<std::uint8_t, 4>;
using Guid = std::array<std::uint8_t, 16>;

struct AdapterId {
    std::uint64_t luid = 0;
    Guid guid{};
    friend constexpr bool operator==(const AdapterId&, const AdapterId&) = default;
};

struct Stamp {
    std::uint64_t generation = 0;
    std::uint64_t capturedAt = 0; // Monotonic sample-start time, same units as now.
};

struct DaemonStatus {
    Stamp stamp;
    bool trustedConnected = false;  // Trusted owner/status; never derive from IP.
    std::string_view ipv4;
};

struct ProviderAdapter {
    Stamp stamp;
    // True only when a trusted installed provider positively identifies its
    // live adapter, not from its name, a known GUID constant, or guessed IP.
    bool ownershipVerified = false;
    AdapterId id;
};

struct Assignment {
    Ipv4 address;
    bool preferred = false;
};

struct Interface {
    AdapterId id;
    bool operational = false;
    // Include all IPv4 assignments, even tentative/unusable duplicates.
    std::span<const Assignment> ipv4;
};

struct Inventory {
    Stamp stamp;
    bool complete = false;
    std::span<const Interface> interfaces;
};

struct VerifiedAdapter {
    AdapterId id;
    Ipv4 address;
    std::uint64_t generation;
};

enum class Block {
    None, Stale, DaemonUnavailable, OwnerUnknown, InvalidIpv4,
    IncompleteInventory, Ambiguous, Missing, Unusable
};

struct Resolution {
    std::optional<VerifiedAdapter> adapter;
    Block reason;
};

namespace detail {

constexpr bool validId(const AdapterId& id) {
    if (!id.luid) return false;
    for (const auto byte : id.guid) if (byte) return true;
    return false;
}

constexpr bool fresh(Stamp s, std::uint64_t generation,
                     std::uint64_t now, std::uint64_t maxAge) {
    return generation && maxAge && s.generation == generation &&
           s.capturedAt <= now && now - s.capturedAt <= maxAge;
}

// Strict dotted decimal. The CLI may append a prefix; validate it but never
// use it as address/ownership evidence. Match just the four address octets.
constexpr std::optional<Ipv4> parseIpv4(std::string_view s) {
    if (s.size() < 7 || s.size() > 18) return std::nullopt;
    std::size_t i = 0;
    const auto parseDecimal = [&](unsigned max, unsigned maxDigits) -> std::optional<unsigned> {
        const auto begin = i;
        unsigned value = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            if (i - begin == maxDigits) return std::nullopt;
            value = value * 10 + static_cast<unsigned>(s[i++] - '0');
        }
        if (i == begin || (i - begin > 1 && s[begin] == '0') || value > max)
            return std::nullopt;
        return value;
    };
    Ipv4 ip{};
    for (std::size_t octet = 0; octet < ip.size(); ++octet) {
        if (octet && (i == s.size() || s[i++] != '.')) return std::nullopt;
        const auto byte = parseDecimal(255, 3);
        if (!byte) return std::nullopt;
        ip[octet] = static_cast<std::uint8_t>(*byte);
    }
    if (i != s.size()) {
        if (s[i++] != '/' || !parseDecimal(32, 2) || i != s.size()) return std::nullopt;
    }
    if (!ip[0] || ip[0] == 127 || ip[0] >= 224 ||
        (ip[0] == 169 && ip[1] == 254)) return std::nullopt;
    return ip;
}

} // namespace detail

// Correlation only. Does not authorize a peer, bind a listener, validate a
// path, or set signaling/media/authReady in NetworkModePolicy. Revalidate or
// discard on a provider/OS invalidation before any later use.
constexpr Resolution resolve(DaemonStatus status, ProviderAdapter provider,
                             Inventory inventory, std::uint64_t currentGeneration,
                             std::uint64_t now, std::uint64_t maxAge) {
    using detail::fresh;
    using detail::validId;
    if (!fresh(status.stamp, currentGeneration, now, maxAge) ||
        !fresh(provider.stamp, currentGeneration, now, maxAge) ||
        !fresh(inventory.stamp, currentGeneration, now, maxAge))
        return {{}, Block::Stale};
    if (!status.trustedConnected) return {{}, Block::DaemonUnavailable};
    if (!provider.ownershipVerified || !validId(provider.id)) return {{}, Block::OwnerUnknown};
    const auto address = detail::parseIpv4(status.ipv4);
    if (!address) return {{}, Block::InvalidIpv4};

    if (!inventory.complete || inventory.interfaces.size() > 256)
        return {{}, Block::IncompleteInventory};

    const Interface* owner = nullptr;
    const Interface* addressOwner = nullptr;
    bool preferred = false;
    std::size_t entries = 0;
    for (const auto& adapter : inventory.interfaces) {
        if (!validId(adapter.id) || adapter.ipv4.size() > 4096 - entries)
            return {{}, Block::IncompleteInventory};
        entries += adapter.ipv4.size();
        if (adapter.id.luid == provider.id.luid || adapter.id.guid == provider.id.guid) {
            if (owner || adapter.id != provider.id) return {{}, Block::Ambiguous};
            owner = &adapter;
        }
        for (const auto& binding : adapter.ipv4) {
            if (binding.address != *address) continue;
            if (addressOwner) return {{}, Block::Ambiguous};
            addressOwner = &adapter;
            preferred = binding.preferred;
        }
    }
    if (!owner || owner != addressOwner) return {{}, Block::Missing};
    if (!owner->operational || !preferred) return {{}, Block::Unusable};
    return {VerifiedAdapter{owner->id, *address, currentGeneration}, Block::None};
}

} // namespace tv::netbird_scope
