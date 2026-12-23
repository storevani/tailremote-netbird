#pragma once
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tv {
enum class NetBirdState {
    NotInstalled, DaemonUnavailable, TimedOut, OutputTooLarge,
    InvalidStatus, Disconnected, Connecting, Connected, Unknown
};

struct NetBirdPeer {
    std::string name, ip, ipv6, status, connectionType;
    std::optional<double> latencyMs;
};

struct NetBirdStatus {
    NetBirdState state = NetBirdState::Unknown;
    std::string name, ip, ipv6;
    std::vector<NetBirdPeer> peers;
};

// Discovery inventory only. Does not prove that a peer runs TailRemote and
// is never consulted for listener policy, permissions or peer identity.
inline constexpr size_t kNetBirdStatusMaxBytes = 2 * 1024 * 1024;
NetBirdStatus parseNetBirdStatus(std::string_view json);
NetBirdStatus readNetBird();  // Call from a worker, not the UI thread.
const char* netBirdStateLabel(NetBirdState state);
}  // namespace tv
