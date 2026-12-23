#include "NetBirdAdapterEvidence.h"

#include <cstdio>

using namespace tv::netbird_scope;

namespace {

constexpr Stamp sample{7, 100};
constexpr AdapterId bird{1, {11}};
constexpr AdapterId other{2, {22}};
constexpr AdapterId duplicateLuid{1, {22}};
constexpr AdapterId duplicateGuid{2, {11}};
constexpr Ipv4 birdIp{192, 0, 2, 40};
constexpr Ipv4 tsIp{100, 64, 0, 5};
constexpr Assignment birdAddr[]{{birdIp, true}};
constexpr Assignment tsAddr[]{{tsIp, true}};
constexpr Assignment unverifiedAddr[]{{birdIp, false}};
constexpr Assignment repeatedAddr[]{{birdIp, true}, {birdIp, false}};
constexpr Interface good[]{{bird, true, birdAddr}, {other, true, tsAddr}};
constexpr Interface wrong[]{{bird, true, tsAddr}, {other, true, birdAddr}};
constexpr Interface both[]{{bird, true, birdAddr}, {other, false, unverifiedAddr}};
constexpr Interface sameLuid[]{{bird, true, birdAddr}, {duplicateLuid, true, tsAddr}};
constexpr Interface sameGuid[]{{duplicateGuid, true, tsAddr}, {bird, true, birdAddr}};
constexpr Interface repeatedId[]{{bird, true, birdAddr}, {bird, true, tsAddr}};
constexpr Interface repeatedAssignment[]{{bird, true, repeatedAddr}};
constexpr Interface down[]{{bird, false, birdAddr}};
constexpr Interface tentative[]{{bird, true, unverifiedAddr}};
constexpr Interface unknownId[]{{bird, true, birdAddr}, {{}, true, tsAddr}};

constexpr ProviderAdapter owner{sample, true, bird};
constexpr DaemonStatus connected{sample, true, "192.0.2.40/24"};

constexpr Resolution inspect(std::span<const Interface> interfaces, DaemonStatus d = connected,
                             ProviderAdapter p = owner, Stamp s = sample, bool whole = true,
                             std::uint64_t generation = 7, std::uint64_t now = 105,
                             std::uint64_t maxAge = 20) {
    return resolve(d, p, {s, whole, interfaces}, generation, now, maxAge);
}

constexpr auto match = inspect(good);
static_assert(match.adapter && match.reason == Block::None);
static_assert(match.adapter->id == bird && match.adapter->address == birdIp);
static_assert(match.adapter->generation == 7);
static_assert(inspect(good, {sample, true, "192.0.2.40"}).adapter.has_value());
static_assert(!inspect(good, {sample, true, "100.64.0.5"}).adapter);
static_assert(inspect(wrong).reason == Block::Missing);
static_assert(inspect(both).reason == Block::Ambiguous);
static_assert(inspect(sameLuid).reason == Block::Ambiguous);
static_assert(inspect(sameGuid).reason == Block::Ambiguous);
static_assert(inspect(repeatedId).reason == Block::Ambiguous);
static_assert(inspect(repeatedAssignment).reason == Block::Ambiguous);
static_assert(inspect(down).reason == Block::Unusable);
static_assert(inspect(tentative).reason == Block::Unusable);
static_assert(inspect(unknownId).reason == Block::IncompleteInventory);
static_assert(inspect(good, connected, owner, sample, false).reason == Block::IncompleteInventory);
static_assert(inspect(good, connected, {sample, false, bird}).reason == Block::OwnerUnknown);
static_assert(inspect(good, {sample, false, "192.0.2.40"}).reason == Block::DaemonUnavailable);
static_assert(inspect(good, {Stamp{6, 100}, true, "192.0.2.40"}).reason == Block::Stale);
static_assert(inspect(good, connected, {Stamp{8, 100}, true, bird}).reason == Block::Stale);
static_assert(inspect(good, connected, owner, {7, 99}, true, 7, 120).reason == Block::Stale);
static_assert(inspect(good, connected, owner, {7, 106}).reason == Block::Stale);
static_assert(inspect(good, connected, owner, sample, true, 0).reason == Block::Stale);
static_assert(inspect(good, connected, owner, sample, true, 7, 120).adapter.has_value());
static_assert(inspect(good, connected, owner, sample, true, 7, 120, 0).reason == Block::Stale);
static_assert(inspect(good, {sample, true, "192.0.002.40"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.0.2.40/033"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.0.2.40/33"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.0.2.40/"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.0.2.40\n"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "::ffff:192.0.2.40"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.02.40"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "192.0.2.256"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "224.0.0.1"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "127.0.0.1"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "169.254.1.2"}).reason == Block::InvalidIpv4);
static_assert(inspect(good, {sample, true, "0.0.0.0"}).reason == Block::InvalidIpv4);

} // namespace

int main() {
    const std::array<Interface, 257> excessiveInterfaces{};
    const std::array<Assignment, 4097> excessiveAddresses{};
    const Interface oversize[]{{bird, true, excessiveAddresses}};
    if (inspect(excessiveInterfaces).reason != Block::IncompleteInventory ||
        inspect(oversize).reason != Block::IncompleteInventory) {
        std::fputs("Oversized adapter evidence must be rejected.\n", stderr);
        return 1;
    }
    std::puts("NetBird adapter evidence: synthetic IPv4, duplicate, owner and freshness checks passed.");
}
