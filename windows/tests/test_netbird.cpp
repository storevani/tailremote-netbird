#include "NetBird.h"
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <string>

using namespace tv;

void check(bool ok, const char* msg) {
    if (!ok) {
        std::cerr << msg << '\n';
        std::exit(1);
    }
}

int main() {
    // Synthetic values; field names and latency units from NetBird v0.83.2.
    auto result = parseNetBirdStatus(R"({
      "cliVersion":"0.83.2","daemonStatus":"Connected",
      "fqdn":"router.example.test.","netbirdIp":"100.64.3.10/16","netbirdIpv6":"fd00::1234/64",
      "publicKey":"not exposed","events":[{"somePrivateValue":true}],
      "peers":{"total":5,"connected":3,"details":[
        {"fqdn":"one.example.test","netbirdIp":"100.64.3.21","status":"Connected","connectionType":"P2P","latency":12500000},
        {"fqdn":"two.example.test","netbirdIpv6":"fd00::2345","status":"Connected","connectionType":"Relayed","latency":83000000},
        {"fqdn":"idle.example.test","status":"Idle","connectionType":"P2P","latency":80000000},
        {"fqdn":"unknown.example.test","status":"Connected","connectionType":"Other","latency":0},
        {"fqdn":"<bad>.example.test","netbirdIp":"100.64.999.1","netbirdIpv6":":::","status":"junk"}
      ]}
    })");
    check(result.state == NetBirdState::Connected && result.name == "router.example.test", "modern daemon and name");
    check(result.ip == "100.64.3.10" && result.ipv6 == "fd00::1234", "CIDR and IPv6");
    check(result.peers.size() == 4, "skip peer with no usable name or address");
    check(result.peers[0].ip == "100.64.3.21" && result.peers[0].connectionType == "P2P" &&
        result.peers[0].latencyMs && std::abs(*result.peers[0].latencyMs - 12.5) < 0.0001, "P2P and nanoseconds to milliseconds");
    check(result.peers[1].ipv6 == "fd00::2345" && result.peers[1].connectionType == "Relayed" &&
        result.peers[1].latencyMs == 83.0, "relayed");
    check(result.peers[2].status == "Idle" && result.peers[2].connectionType.empty() &&
        !result.peers[2].latencyMs, "no stale metrics for idle peer");
    check(result.peers[3].connectionType.empty() && !result.peers[3].latencyMs, "unknown path and zero latency");

    auto legacy = parseNetBirdStatus(R"({"netbirdIp":"100.64.3.10/16","management":{"connected":true},"signal":{"connected":true},"peers":{"details":null}})");
    check(legacy.state == NetBirdState::Unknown && legacy.ip == "100.64.3.10" && legacy.peers.empty(), "legacy state not inferred");
    check(parseNetBirdStatus(R"({"netbirdIp":"100.64.3.10/16","management":{"connected":true}})").ip.empty(), "insufficient legacy data");
    check(parseNetBirdStatus(R"({"daemonStatus":"Connected","cliVersion":"0.83.2"})").state ==
        NetBirdState::Unknown, "another user owns the session or incomplete status");
    auto disconnected = parseNetBirdStatus(R"({"daemonStatus":"SessionExpired","netbirdIp":"100.64.3.10","peers":{"details":[{"fqdn":"stale.example.test"}]}})");
    check(disconnected.state == NetBirdState::Disconnected && disconnected.ip.empty() && disconnected.peers.empty(), "discard stale data on logout");
    check(parseNetBirdStatus(R"({"daemonStatus":"Connecting"})").state == NetBirdState::Connecting, "connecting state");
    check(parseNetBirdStatus(R"({"daemonStatus":"futureState","netbirdIp":"100.64.3.10/16","management":{"connected":true},"signal":{"connected":true}})").state ==
        NetBirdState::Unknown, "unrecognized modern state cannot become connected");

    for (const auto* malformed : {"", "{", "[]", "{}", "daemon unavailable", "{\"daemonStatus\":42}"}) {
        check(parseNetBirdStatus(malformed).state == NetBirdState::InvalidStatus, "invalid JSON or schema");
    }
    check(parseNetBirdStatus(R"({"daemonStatus":"Connected","netbirdIp":"100.64.3.10/33","netbirdIpv6":"fd00::1/129"})").state ==
        NetBirdState::Unknown, "bad subnet prefix");
    check(parseNetBirdStatus(R"({"daemonStatus":"Connected","netbirdIp":"100.64.3.10\u0000","netbirdIpv6":"fd00::1/ 64"})").state ==
        NetBirdState::Unknown, "injected control or whitespace");
    check(parseNetBirdStatus(std::string(kNetBirdStatusMaxBytes + 1, ' ')).state ==
        NetBirdState::OutputTooLarge, "bounded parser");

    std::string many = R"({"daemonStatus":"Connected","netbirdIp":"100.64.3.10","peers":{"details":[)";
    for (int i = 0; i < 520; ++i) {
        if (i) many += ',';
        many += R"({"fqdn":"fixture.example.test"})";
    }
    many += "]}}";
    check(parseNetBirdStatus(many).peers.size() == 512, "bounded visible inventory");
    std::cout << "NetBird status tests passed\n";
}
