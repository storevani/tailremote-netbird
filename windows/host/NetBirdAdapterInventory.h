#pragma once

#include "NetBirdAdapterEvidence.h"

#include <cstdint>
#include <optional>
#include <vector>

namespace tv::netbird_scope {

// Owned snapshot of every IPv4-capable Windows interface, the OS half of the
// NetBird adapter correlation. It never identifies which adapter NetBird owns:
// ProviderAdapter::ownershipVerified must come from a trusted NetBird source,
// which v0.85.2 does not expose, so NetBird Only stays unavailable.
class AdapterInventory {
public:
    // interfaces_ holds spans into storage_: copying would leave them pointing
    // at the source. Moving keeps the vector buffers, so it is safe.
    AdapterInventory() = default;
    AdapterInventory(const AdapterInventory&) = delete;
    AdapterInventory& operator=(const AdapterInventory&) = delete;
    AdapterInventory(AdapterInventory&&) noexcept = default;
    AdapterInventory& operator=(AdapterInventory&&) noexcept = default;

    Inventory view() const { return {stamp_, complete_, interfaces_}; }
    // IPv4 interface index for UDP pinning (tailrtc_create_scoped_ipv4).
    std::optional<std::uint32_t> ipv4IfIndex(const AdapterId& id) const;

private:
    friend std::optional<AdapterInventory> collectAdapterInventory(Stamp stamp);
    Stamp stamp_;
    bool complete_ = false;
    std::vector<std::vector<Assignment>> storage_;
    std::vector<Interface> interfaces_;
    std::vector<std::uint32_t> ifIndex_;
};

// Windows only. Returns nullopt (or complete == false) on any API failure or
// any adapter whose LUID/GUID cannot be read; callers treat both as blocked.
std::optional<AdapterInventory> collectAdapterInventory(Stamp stamp);

} // namespace tv::netbird_scope
