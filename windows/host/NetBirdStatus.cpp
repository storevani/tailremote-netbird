#include "NetBird.h"
#include "Json.h"
#include <charconv>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace tv {
namespace {
constexpr size_t kPeerLimit = 512;

std::string dnsName(std::string s) {
    if (s.ends_with('.')) s.pop_back();
    if (s.empty() || s.size() > 253) return {};
    size_t count = 0;
    char previous = '\0';
    for (char c : s) {
        const bool alphanumeric = (c >= 'a' && c <= 'z') ||
                                  (c >= 'A' && c <= 'Z') ||
                                  (c >= '0' && c <= '9');
        if (c == '.') {
            if (count == 0 || previous == '-') return {};
            count = 0;
        } else if ((!alphanumeric && c != '-') || (count == 0 && c == '-') || ++count > 63) {
            return {};
        }
        previous = c;
    }
    return (count && previous != '-') ? s : std::string{};
}

std::string ipAddress(std::string s, int family) {
    if (s.empty() || s.size() > 64 ||
        s.find_first_not_of("abcdefABCDEF0123456789:./") != std::string::npos) return {};
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        int mask = 0;
        const auto end = s.data() + s.size();
        const auto [next, err] = std::from_chars(s.data() + slash + 1, end, mask);
        if (err != std::errc{} || next != end || mask < 0 ||
            mask > (family == AF_INET ? 32 : 128)) return {};
        s.resize(slash);
    }
    unsigned char bytes[16]{};
#ifdef _WIN32
    return InetPtonA(family, s.c_str(), bytes) == 1 ? s : std::string{};
#else
    return inet_pton(family, s.c_str(), bytes) == 1 ? s : std::string{};
#endif
}
}  // namespace

const char* netBirdStateLabel(NetBirdState state) {
    switch (state) {
    case NetBirdState::NotInstalled: return "NetBird not found in the default install directory";
    case NetBirdState::DaemonUnavailable: return "NetBird status command unavailable";
    case NetBirdState::TimedOut: return "NetBird status timed out";
    case NetBirdState::OutputTooLarge: return "NetBird status output exceeded its limit";
    case NetBirdState::InvalidStatus: return "NetBird status JSON unavailable or invalid";
    case NetBirdState::Disconnected: return "NetBird disconnected";
    case NetBirdState::Connecting: return "NetBird connecting";
    case NetBirdState::Connected: return "NetBird connected";
    default: return "NetBird connection state unknown";
    }
}

NetBirdStatus parseNetBirdStatus(std::string_view json) {
    if (json.size() > kNetBirdStatusMaxBytes) return {NetBirdState::OutputTooLarge, {}, {}, {}, {}};
    auto doc = JsonDoc::parse(json);
    auto root = doc.root();
    if (!root.isObject() || (!root["daemonStatus"].isString() &&
        !root["cliVersion"].isString() && !root["daemonVersion"].isString() &&
        !root["netbirdIp"].isString() && !root["peers"].isObject())) {
        return {NetBirdState::InvalidStatus, {}, {}, {}, {}};
    }

    NetBirdStatus status;
    const auto daemon = root.str("daemonStatus");
    if (daemon == "Connecting") return {NetBirdState::Connecting, {}, {}, {}, {}};
    if (daemon == "Idle" || daemon == "NeedsLogin" || daemon == "LoginFailed" ||
        daemon == "SessionExpired" || daemon == "Disconnected") {
        return {NetBirdState::Disconnected, {}, {}, {}, {}};
    }

    status.ip = ipAddress(root.str("netbirdIp"), AF_INET);
    status.ipv6 = ipAddress(root.str("netbirdIpv6"), AF_INET6);
    // Modern Windows clients can report daemonStatus=Connected without a
    // FullStatus if the connection belongs to another Windows user.
    if (status.ip.empty() && status.ipv6.empty()) return {};
    if (daemon != "Connected") {
        // Older schema has no daemonStatus; use both positive infrastructure
        // signals plus the assigned local address, never merely a CIDR.
        if (!daemon.empty() || !root["management"].boolean("connected", false) ||
            !root["signal"].boolean("connected", false)) return {};
    }

    // Older output can prove only the two separate control-plane signals,
    // never the modern daemon state. Keep the inventory with an unknown state.
    if (daemon == "Connected") status.state = NetBirdState::Connected;
    status.name = dnsName(root.str("fqdn"));
    root["peers"]["details"].forEachArray([&](JsonVal value) {
        if (!value.isObject() || status.peers.size() >= kPeerLimit) return;
        NetBirdPeer peer;
        peer.name = dnsName(value.str("fqdn"));
        peer.ip = ipAddress(value.str("netbirdIp"), AF_INET);
        peer.ipv6 = ipAddress(value.str("netbirdIpv6"), AF_INET6);
        if (peer.name.empty() && peer.ip.empty() && peer.ipv6.empty()) return;
        const auto state = value.str("status");
        if (state == "Connected" || state == "Connecting" || state == "Idle" ||
            state == "Disconnected") peer.status = state;
        if (state == "Connected") {
            const auto type = value.str("connectionType");
            if (type == "Relayed" || type == "P2P") peer.connectionType = type;
            auto latency = value["latency"];
            if (latency.isInt() && latency.i64() > 0) {
                peer.latencyMs = static_cast<double>(latency.i64()) / 1000000.0;
            }
        }
        status.peers.push_back(std::move(peer));
    });
    return status;
}
}  // namespace tv
