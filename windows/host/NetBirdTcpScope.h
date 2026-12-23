#pragma once

#include <cstdint>
#include <span>

namespace tv::netbird_scope {

// One row of the Windows IPv4 interface table (GetIpInterfaceTable).
struct IpInterfaceRow {
    std::uint32_t ifIndex = 0;
    bool weakHostReceive = false;
    bool weakHostSend = false;
    bool forwarding = false;
};

enum class TcpScopeBlock { None, IncompleteTable, ScopeMissing, Duplicate, WeakHostReceive, Forwarding, WeakHostSend };

// A TCP listener bound to the NetBird IPv4 only stays on that interface under
// the strong host model. Windows applies it by default, but weak host receive
// or forwarding on ANY interface would let a packet for the NetBird address
// arriving from LAN/Tailscale reach the listener, so refuse in that case.
// Re-check on every scope generation; the host must stop the listener when
// the generation is revoked.
constexpr TcpScopeBlock checkTcpScope(std::span<const IpInterfaceRow> rows, bool complete,
                                      std::uint32_t scopeIfIndex) {
    if (!complete || rows.empty() || rows.size() > 1024) return TcpScopeBlock::IncompleteTable;
    const IpInterfaceRow* scope = nullptr;
    for (const auto& row : rows) {
        if (row.ifIndex == 0) return TcpScopeBlock::IncompleteTable;
        if (row.ifIndex == scopeIfIndex) {
            if (scope) return TcpScopeBlock::Duplicate;
            scope = &row;
        }
        if (row.weakHostReceive) return TcpScopeBlock::WeakHostReceive;
        if (row.forwarding) return TcpScopeBlock::Forwarding;
    }
    if (!scope || scopeIfIndex == 0) return TcpScopeBlock::ScopeMissing;
    if (scope->weakHostSend) return TcpScopeBlock::WeakHostSend;
    return TcpScopeBlock::None;
}

} // namespace tv::netbird_scope
