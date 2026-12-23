#include "NetBirdBinding.h"

#include <cstdio>

using namespace tv;
using namespace tv::netbird_scope;

namespace {
int failures = 0;
void expect(bool ok, const char* what) {
    if (!ok) { std::fprintf(stderr, "FAILED: %s\n", what); ++failures; }
}
constexpr AdapterId nb{1, {11}};
constexpr AdapterId lan{2, {22}};
constexpr AdapterId ts{3, {33}};
std::optional<std::uint32_t> idx(const AdapterId& id) {
    if (id.luid == 1) return 17;
    if (id.luid == 2) return 5;
    if (id.luid == 3) return 9;
    return std::nullopt;
}
NetBirdStatus connected(std::string ip = "100.90.1.2") {
    NetBirdStatus s;
    s.state = NetBirdState::Connected;
    s.ip = std::move(ip);
    s.name = "host.netbird.cloud";
    s.peers = {{"phone.netbird.cloud", "100.90.3.4", "", "Connected", "P2P", {}},
               {"laptop.netbird.cloud", "100.90.5.6", "", "Idle", "", {}},
               {"bad", "not-an-ip", "", "Connected", "", {}},
               {"self", "100.90.1.2", "", "Connected", "", {}}};
    return s;
}
} // namespace

int main() {
    const Assignment nbAddr[]{{{100, 90, 1, 2}, true}};
    const Assignment nbTentative[]{{{100, 90, 1, 2}, false}};
    const Assignment lanAddr[]{{{192, 168, 1, 10}, true}};
    const Assignment tsAddr[]{{{100, 64, 0, 7}, true}};
    const Assignment lanDup[]{{{100, 90, 1, 2}, true}};
    const Interface good[]{{lan, true, lanAddr}, {nb, true, nbAddr}, {ts, true, tsAddr}};
    const Inventory inv{{1, 1}, true, good};

    auto r = selectNetBirdBinding(connected(), inv, idx);
    expect(r.binding && r.reason == BindingBlock::None, "binding found");
    expect(r.binding->ip == "100.90.1.2" && r.binding->ifIndex == 17 && r.binding->id == nb, "binding fields");
    expect(r.binding->fqdn == "host.netbird.cloud", "fqdn kept");
    expect(r.binding->connectedPeers.size() == 1 && r.binding->connectedPeers[0].ip == "100.90.3.4",
           "only connected, valid, non-self peers allowed");
    expect(isConnectedPeer(*r.binding, "100.90.3.4") && !isConnectedPeer(*r.binding, "100.90.5.6") &&
               !isConnectedPeer(*r.binding, "192.168.1.20") && !isConnectedPeer(*r.binding, "100.64.0.7"),
           "LAN, Tailscale and idle peers are not allowed");

    auto disc = connected();
    disc.state = NetBirdState::Disconnected;
    expect(selectNetBirdBinding(disc, inv, idx).reason == BindingBlock::NotConnected, "disconnected");
    auto notInstalled = connected();
    notInstalled.state = NetBirdState::NotInstalled;
    expect(!selectNetBirdBinding(notInstalled, inv, idx).binding, "not installed");
    expect(selectNetBirdBinding(connected(""), inv, idx).reason == BindingBlock::InvalidIpv4, "no ip");
    expect(selectNetBirdBinding(connected("127.0.0.1"), inv, idx).reason == BindingBlock::InvalidIpv4, "loopback ip");
    expect(selectNetBirdBinding(connected(), {{1, 1}, false, good}, idx).reason == BindingBlock::IncompleteInventory,
           "incomplete inventory");
    const Interface dup[]{{lan, true, lanDup}, {nb, true, nbAddr}};
    expect(selectNetBirdBinding(connected(), {{1, 1}, true, dup}, idx).reason == BindingBlock::Ambiguous,
           "same address on LAN adapter refuses");
    const Interface missing[]{{lan, true, lanAddr}};
    expect(selectNetBirdBinding(connected(), {{1, 1}, true, missing}, idx).reason == BindingBlock::Missing, "missing");
    const Interface down[]{{nb, false, nbAddr}};
    expect(selectNetBirdBinding(connected(), {{1, 1}, true, down}, idx).reason == BindingBlock::Unusable, "down");
    const Interface tentative[]{{nb, true, nbTentative}};
    expect(selectNetBirdBinding(connected(), {{1, 1}, true, tentative}, idx).reason == BindingBlock::Unusable,
           "tentative address");
    const Interface unknown[]{{{0, {}}, true, lanAddr}, {nb, true, nbAddr}};
    expect(selectNetBirdBinding(connected(), {{1, 1}, true, unknown}, idx).reason == BindingBlock::IncompleteInventory,
           "adapter without id");
    expect(selectNetBirdBinding(connected(), inv, [](const AdapterId&) { return std::optional<std::uint32_t>{}; })
                   .reason == BindingBlock::NoIfIndex, "no ifindex");

    // Scope keys change with IP, adapter or interface index.
    auto k1 = scopeKeyOf(*r.binding);
    const Assignment nbAddr2[]{{{100, 90, 1, 9}, true}};
    const Interface moved[]{{nb, true, nbAddr2}};
    auto r2 = selectNetBirdBinding(connected("100.90.1.9"), {{1, 1}, true, moved}, idx);
    expect(r2.binding && !(scopeKeyOf(*r2.binding) == k1), "IP change is a new scope");
    ScopeLifecycle life;
    const auto g1 = life.observe(k1).active;
    const auto change = life.observe(scopeKeyOf(*r2.binding));
    expect(g1 && change.revoke == g1 && change.active && change.active != g1, "lifecycle revokes on IP change");
    for (int b = 0; b <= 7; ++b) expect(bindingBlockLabel(static_cast<BindingBlock>(b)) != nullptr, "labels");

    if (failures) return 1;
    std::puts("NetBird binding: single preferred owner, connected peers only, LAN and Tailscale excluded.");
}
