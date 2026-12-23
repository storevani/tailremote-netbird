#include "../../windows/host/NetworkModePolicy.h"

#include <cstdio>
#include <initializer_list>

using namespace tv::network_policy;

constexpr ScopeEvidence verified{true, true, true, 7};
constexpr Evidence all{verified, verified, verified, true};
constexpr Evidence noEvidence{};
constexpr auto fresh = plan({Profile::Fresh, Mode::Lan, true, true}, all);
static_assert(fresh.eligible == Mode::LocalOnly && fresh.introduceNetBird);
static_assert(!plan({Profile::Fresh}, noEvidence).introduceNetBird);

constexpr auto legacy = plan({Profile::Legacy, Mode::Lan, false, true}, all);
static_assert(legacy.eligible == Mode::LocalOnly && legacy.confirmLegacyLan);
constexpr auto legacyTailscale = plan({Profile::Legacy, Mode::Lan, true, true}, all);
static_assert(legacyTailscale.eligible == Mode::TailscaleOnly && legacyTailscale.confirmLegacyLan);
static_assert(plan({Profile::Legacy, Mode::Lan, true, false}, noEvidence).eligible == Mode::LocalOnly);
static_assert(plan({Profile::Invalid, Mode::NetBirdOnly}, all).hold == Hold::InvalidProfile);
static_assert(plan({Profile::Explicit, static_cast<Mode>(255)}, all).hold == Hold::InvalidProfile);

constexpr SavedIntent nb{Profile::Explicit, Mode::NetBirdOnly};
constexpr SavedIntent ts{Profile::Explicit, Mode::TailscaleOnly};
constexpr SavedIntent lan{Profile::Explicit, Mode::Lan};
constexpr auto both = plan(nb, all);
static_assert(both.eligible == Mode::NetBirdOnly && both.generation == 7);
static_assert(plan(nb, {verified, {}, verified, true}).eligible == Mode::LocalOnly);
static_assert(plan(ts, {{}, verified, verified, true}).eligible == Mode::LocalOnly);
static_assert(plan(lan, {verified, verified, {}, true}).eligible == Mode::LocalOnly);
static_assert(plan(lan, {verified, verified, {true, true, false, 7}, true}).hold == Hold::AwaitingAuth);

constexpr bool prerequisitesAreRequired() {
    for (unsigned bits = 0; bits < 16; ++bits) {
        const ScopeEvidence x{
            bool(bits & 1), bool(bits & 2), bool(bits & 4), bits & 8 ? 7u : 0u,
        };
        for (const auto target : {Mode::TailscaleOnly, Mode::NetBirdOnly, Mode::Lan}) {
            Evidence e{verified, verified, verified, true};
            if (target == Mode::TailscaleOnly) e.tailscale = x;
            if (target == Mode::NetBirdOnly) e.netbird = x;
            if (target == Mode::Lan) e.lan = x;
            const auto p = plan({Profile::Explicit, target}, e);
            if (bits == 15) {
                if (p.eligible != target || p.generation != 7 || p.hold != Hold::None) return false;
            } else if (p.eligible != Mode::LocalOnly || p.generation != 0 ||
                       p.hold != (((bits & 11) == 11) ? Hold::AwaitingAuth : Hold::AwaitingScope)) {
                return false;
            }
        }
    }
    return true;
}
static_assert(prerequisitesAreRequired());
static_assert(sameRemoteScope(both, plan(nb, all)));
static_assert(!sameRemoteScope(both, plan(nb, {verified, {true, true, true, 8}, verified, true})));
static_assert(!sameRemoteScope(both, plan(nb, {verified, {}, verified, true})));
static_assert(!sameRemoteScope(both, plan(ts, all)));
static_assert(!sameRemoteScope(fresh, fresh));

int main() {
    std::puts("Network mode policy: migration, fail-closed, 48 prerequisite combinations and scope transitions passed.");
}
