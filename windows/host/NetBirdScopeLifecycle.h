#pragma once

#include "NetBirdAdapterEvidence.h"

#include <cstdint>
#include <limits>
#include <optional>
#include <string>

namespace tv::netbird_scope {

// Everything an endpoint was opened against. Any difference, including the
// NetBird profile or the IPv4 interface index used for UDP pinning, is a new
// scope: old endpoints/sessions are revoked, never migrated.
struct ScopeKey {
    AdapterId id;
    Ipv4 address{};
    std::uint32_t ipv4IfIndex = 0;
    std::string profile;
    friend bool operator==(const ScopeKey&, const ScopeKey&) = default;
};

struct ScopeChange {
    // Generation whose TCP/HTTP/signaling and UDP/ICE endpoints and sessions
    // must all be closed now; 0 when nothing was active.
    std::uint64_t revoke = 0;
    // Generation that may be used for new endpoints; 0 when none.
    std::uint64_t active = 0;
};

// Fail-closed generation tracker. Not wired to the host yet: the caller must
// still close every endpoint of `revoke` before opening anything for
// `active`, and must never fall back to LAN or Tailscale while active == 0.
class ScopeLifecycle {
public:
    // Feed every fresh evaluation, verified or not. A loss always revokes; a
    // later re-verification of the very same adapter gets a new generation.
    ScopeChange observe(const std::optional<ScopeKey>& verified) {
        ScopeChange change;
        if (current_ && verified && *current_ == *verified && valid(*verified)) {
            change.active = generation_;
            return change;
        }
        change.revoke = current_ ? generation_ : 0;
        current_.reset();
        generation_ = 0;
        if (!verified || !valid(*verified) || exhausted_) return change;
        if (next_ == std::numeric_limits<std::uint64_t>::max()) {
            exhausted_ = true; // Never reuse a generation; stay closed instead.
            return change;
        }
        generation_ = next_++;
        current_ = *verified;
        change.active = generation_;
        return change;
    }

    // Host shutdown, user switching modes, or any OS invalidation callback.
    std::uint64_t revokeAll() { return observe(std::nullopt).revoke; }

    bool admits(std::uint64_t endpointGeneration) const {
        return current_ && endpointGeneration != 0 && endpointGeneration == generation_;
    }
    std::uint64_t active() const { return current_ ? generation_ : 0; }

private:
    static bool valid(const ScopeKey& k) {
        const auto& a = k.address; // Same unicast rules as detail::parseIpv4.
        const bool unicast = a[0] != 0 && a[0] != 127 && a[0] < 224 &&
                             !(a[0] == 169 && a[1] == 254);
        return detail::validId(k.id) && k.ipv4IfIndex != 0 && unicast && !k.profile.empty();
    }
    std::optional<ScopeKey> current_;
    std::uint64_t generation_ = 0;
    std::uint64_t next_ = 1;
    bool exhausted_ = false;
};

} // namespace tv::netbird_scope
