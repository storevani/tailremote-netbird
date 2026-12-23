#pragma once

#include <cstdint>

namespace tv::network_policy {

// Pure planning contract. Not wired to listeners, routes, sockets, or settings.
enum class Mode { LocalOnly, TailscaleOnly, NetBirdOnly, Lan };
enum class Profile { Fresh, Legacy, Explicit, Invalid };
enum class Hold { None, AwaitingScope, AwaitingAuth, InvalidProfile };

struct SavedIntent {
    Profile profile = Profile::Invalid;
    Mode choice = Mode::LocalOnly;
    // Migration evidence, not mere installation or address presence.
    bool legacyTailscaleSelected = false;
    // Includes legacy implicit defaults when the user's consent is unknown.
    bool legacyDirectMayBeOn = false;
};

struct ScopeEvidence {
    bool signalingScoped = false;
    bool mediaScoped = false;
    // For LAN this requires trusted HTTPS and the separate LAN key/session
    // policy. For NetBird it includes enrollment/pairing authorization.
    bool authReady = false;
    // Nonzero only for a fresh, positively verified scope. The eventual runtime
    // must invalidate this synchronously on loss, interface/address/account
    // change, or auth change; it must not reuse a previous generation.
    std::uint64_t generation = 0;
};

struct Evidence {
    ScopeEvidence tailscale;
    ScopeEvidence netbird;
    ScopeEvidence lan;
    bool netbirdInstalled = false; // Discovery hint only; never authorization.
};

struct Plan {
    Mode requested = Mode::LocalOnly;
    Mode eligible = Mode::LocalOnly;
    Hold hold = Hold::None;
    bool confirmLegacyLan = false;
    bool introduceNetBird = false;
    std::uint64_t generation = 0;
};

constexpr Plan plan(SavedIntent saved, Evidence observed) {
    Plan p;
    switch (saved.profile) {
    case Profile::Fresh:
        p.introduceNetBird = observed.netbirdInstalled;
        return p;
    case Profile::Legacy:
        p.confirmLegacyLan = saved.legacyDirectMayBeOn;
        p.requested = saved.legacyTailscaleSelected ? Mode::TailscaleOnly : Mode::LocalOnly;
        break;
    case Profile::Explicit:
        p.requested = saved.choice;
        break;
    case Profile::Invalid:
    default:
        p.hold = Hold::InvalidProfile;
        return p;
    }

    ScopeEvidence verified;
    switch (p.requested) {
    case Mode::LocalOnly: return p;
    case Mode::TailscaleOnly: verified = observed.tailscale; break;
    case Mode::NetBirdOnly: verified = observed.netbird; break;
    case Mode::Lan: verified = observed.lan; break;
    default: p.hold = Hold::InvalidProfile; return p;
    }
    if (verified.generation == 0 || !verified.signalingScoped || !verified.mediaScoped) {
        p.hold = Hold::AwaitingScope;
        return p;
    }
    if (!verified.authReady) {
        p.hold = Hold::AwaitingAuth;
        return p;
    }
    p.eligible = p.requested;
    p.generation = verified.generation;
    return p;
}

// Eligibility is not a session grant. Callers must separately enforce the
// current device grant and actually stop listeners/media on an invalidation.
constexpr bool sameRemoteScope(const Plan& before, const Plan& after) {
    return before.eligible != Mode::LocalOnly && before.eligible == after.eligible &&
           before.generation != 0 && before.generation == after.generation;
}

} // namespace tv::network_policy
