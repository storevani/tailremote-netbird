#pragma once

// First-version NetBird control (approved by the repo owner): the NetBird
// adapter is the single operational interface that holds, as a DAD-preferred
// address, the IPv4 that the local NetBird daemon reports. This is address
// correlation, not provider-attested adapter identity; it refuses whenever the
// address is missing, duplicated or not usable, and the caller re-runs it on
// every refresh and closes everything when the result changes.

#include "NetBird.h"
#include "NetBirdAdapterEvidence.h"
#include "NetBirdScopeLifecycle.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tv::netbird_scope {

inline constexpr std::uint16_t kNetBirdControlPort = 7445;
inline constexpr std::size_t kMaxNetBirdPeers = 256;

struct NetBirdPeerAddr {
    std::string name; // NetBird DNS name, may be empty.
    std::string ip;   // NetBird IPv4.
    friend bool operator==(const NetBirdPeerAddr&, const NetBirdPeerAddr&) = default;
};

struct NetBirdBinding {
    AdapterId id;
    Ipv4 address{};
    std::string ip;
    std::uint32_t ifIndex = 0;
    std::string fqdn;
    std::vector<NetBirdPeerAddr> connectedPeers; // Only peers reported Connected.
};

enum class BindingBlock { None, NotConnected, InvalidIpv4, IncompleteInventory, Missing, Ambiguous, Unusable, NoIfIndex };

struct BindingResult {
    std::optional<NetBirdBinding> binding;
    BindingBlock reason = BindingBlock::NotConnected;
};

inline const char* bindingBlockLabel(BindingBlock b) {
    switch (b) {
    case BindingBlock::None: return "";
    case BindingBlock::NotConnected: return "NetBird is not connected";
    case BindingBlock::InvalidIpv4: return "NetBird reported no usable IPv4 address";
    case BindingBlock::IncompleteInventory: return "Could not read the Windows network adapters";
    case BindingBlock::Missing: return "No network adapter holds the NetBird address";
    case BindingBlock::Ambiguous: return "The NetBird address is on more than one adapter";
    case BindingBlock::Unusable: return "The NetBird adapter or address is not ready";
    case BindingBlock::NoIfIndex: return "The NetBird adapter has no IPv4 interface index";
    }
    return "NetBird is unavailable";
}

// ifIndexOf maps an adapter to its IPv4 interface index (0 or nullopt = none).
inline BindingResult selectNetBirdBinding(
    const NetBirdStatus& status, Inventory inventory,
    const std::function<std::optional<std::uint32_t>(const AdapterId&)>& ifIndexOf) {
    BindingResult r;
    if (status.state != NetBirdState::Connected) return r;
    const auto address = detail::parseIpv4(status.ip);
    if (!address) {
        r.reason = BindingBlock::InvalidIpv4;
        return r;
    }
    if (!inventory.complete || inventory.interfaces.size() > 256) {
        r.reason = BindingBlock::IncompleteInventory;
        return r;
    }
    const Interface* owner = nullptr;
    bool preferred = false;
    for (const auto& adapter : inventory.interfaces) {
        if (!detail::validId(adapter.id)) {
            r.reason = BindingBlock::IncompleteInventory;
            return r;
        }
        for (const auto& a : adapter.ipv4) {
            if (a.address != *address) continue;
            if (owner) {
                r.reason = BindingBlock::Ambiguous;
                return r;
            }
            owner = &adapter;
            preferred = a.preferred;
        }
    }
    if (!owner) {
        r.reason = BindingBlock::Missing;
        return r;
    }
    if (!owner->operational || !preferred) {
        r.reason = BindingBlock::Unusable;
        return r;
    }
    const auto ifIndex = ifIndexOf ? ifIndexOf(owner->id) : std::nullopt;
    if (!ifIndex || *ifIndex == 0) {
        r.reason = BindingBlock::NoIfIndex;
        return r;
    }
    NetBirdBinding b;
    b.id = owner->id;
    b.address = *address;
    b.ip = std::to_string(address->at(0)) + '.' + std::to_string(address->at(1)) + '.' +
           std::to_string(address->at(2)) + '.' + std::to_string(address->at(3));
    b.ifIndex = *ifIndex;
    b.fqdn = status.name;
    for (const auto& p : status.peers) {
        if (b.connectedPeers.size() >= kMaxNetBirdPeers) break;
        const auto pip = detail::parseIpv4(p.ip);
        if (p.status != "Connected" || !pip || *pip == *address) continue;
        b.connectedPeers.push_back({p.name, p.ip});
    }
    r.binding = std::move(b);
    r.reason = BindingBlock::None;
    return r;
}

// Scope identity for ScopeLifecycle: any change closes all NetBird endpoints.
inline ScopeKey scopeKeyOf(const NetBirdBinding& b) {
    return {b.id, b.address, b.ifIndex, b.fqdn.empty() ? std::string("netbird") : b.fqdn};
}

inline bool isConnectedPeer(const NetBirdBinding& b, std::string_view ip) {
    for (const auto& p : b.connectedPeers)
        if (p.ip == ip) return true;
    return false;
}

} // namespace tv::netbird_scope
